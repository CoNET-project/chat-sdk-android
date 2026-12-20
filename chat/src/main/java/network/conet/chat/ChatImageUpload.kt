package network.conet.chat
import org.json.JSONObject
import java.io.File
import java.io.RandomAccessFile
import java.net.URL
import java.net.URLEncoder
import javax.net.ssl.HttpsURLConnection
import org.bouncycastle.crypto.digests.KeccakDigest
import java.util.Base64
// One instance per verified document and account generation; serialized off main thread.
internal class ChatImageUpload(private val directory: File, private val name: String = NAME) : AutoCloseable {
 companion object {
  const val NAME="chatImageUpload"; const val CAPABILITY="chat.imageUpload.v1"
  // chatFileUpload (chat.fileUpload.v1): the same wire and engine as the image command, plus a kind field (pdf, video or voice).
  // kind "voice" is accepted only on the voice lane (chat.voiceUpload.v1 declared at hello); the lane is chosen by ChatImageDocument.laneFor.
  const val FILE_NAME="chatFileUpload"; const val FILE_CAPABILITY="chat.fileUpload.v1"
  // chat.voiceUpload.v1: recognition only (not a command). Declared right after FILE_CAPABILITY; the page sends kind "voice" only when hello declares it.
  const val VOICE_CAPABILITY="chat.voiceUpload.v1"
  private const val CHUNK=32768
  private const val MAX_TOTAL=240L*1024*1024
  private const val MAX_SAFE=9007199254740991L
  private const val MAX_RECENT=32
  private val HEAD="data:application/octet-stream;base64,".toByteArray(Charsets.US_ASCII)
  private val COMMON=setOf("type","op","uploadId","owner","peer","total","digest","reqId")
  private val FILE_COMMON=COMMON+setOf("kind")
  private val FILE_KINDS=setOf("pdf","video","voice")
  /** The kind of a file command body, or null when it is missing or not one of pdf, video and voice. */
  fun fileKind(body:JSONObject):String? = (body.opt("kind") as? String)?.takeIf{it in FILE_KINDS}
  fun isCancel(body:JSONObject, name:String=NAME):Boolean {
   val common=if(name==FILE_NAME) FILE_COMMON else COMMON
   return body.opt("type")==name && body.opt("op")=="cancel" &&
    body.keys().asSequence().toSet()==common && listOf("reqId","total").all{body.opt(it) is Int || body.opt(it) is Long} &&
    (name!=FILE_NAME || fileKind(body)!=null)
  }
  private val CHUNK_EXTRA=setOf("offset","data")
  private val OPS=setOf("begin","chunk","finish","cancel")
  private val ADDR=Regex("0x[0-9a-f]{40}")
  private val DIGEST=Regex("0x[0-9a-f]{64}")
  private val UPLOAD_ID=Regex("[0-9a-f]{32}")
 }
 private class Meta(val uploadId:String, val owner:String, val peer:String, val total:Long, val digest:String, val kind:String?)
 private var meta:Meta?=null
 private var buffer: ImageSpool? = null
 private val recent=ArrayDeque<String>()
 private fun invalid():Nothing=throw IllegalArgumentException("invalid")
 private fun stale():Nothing=throw IllegalStateException("stale")
 private fun failed():Nothing=throw IllegalStateException("failed")
 private fun integer(v:Any?, range:LongRange):Long?{
  val n=when(v){ is Int->v.toLong(); is Long->v; else->return null }
  return if(n in range) n else null
 }
 private fun requireActive(id:String, owner:String, peer:String, total:Long, digestHex:String, kind:String?):Meta{
  val m=meta ?: invalid()
  if(m.uploadId!=id||m.owner!=owner||m.peer!=peer||m.total!=total||m.digest!=digestHex||m.kind!=kind) invalid()
  return m
 }
 override fun close(){buffer?.close();buffer=null;meta=null}
 private var tail=ByteArray(0)
 private fun validSlice(data:ByteArray,first:Boolean,last:Boolean):Boolean {
  if(first){
   tail=ByteArray(0)
   if(data.size<=HEAD.size || !data.copyOfRange(0,HEAD.size).contentEquals(HEAD))return false
  }
  val block=tail+(if(first)data.copyOfRange(HEAD.size,data.size)else data)
  val end=block.size-block.size%4
  if(last && end!=block.size)return false
  tail=block.copyOfRange(end,block.size)
  val part=block.copyOfRange(0,end)
  if(part.isEmpty()||(!last&&part.contains(61.toByte())))return false
  return runCatching{Base64.getEncoder().encode(Base64.getDecoder().decode(part)).contentEquals(part)}.getOrDefault(false)
 }
 fun handle(body:JSONObject, owner:String, current:()->Boolean, upload:(ImageSpool,String)->String):JSONObject {
  if(!current()) stale()
  val op=body.opt("op") as? String ?: invalid()
  if(op !in OPS) invalid()
  val common=if(name==FILE_NAME) FILE_COMMON else COMMON
  if(body.keys().asSequence().toSet()!=(if(op=="chunk") common+CHUNK_EXTRA else common)) invalid()
  if(body.opt("type")!=name) invalid()
  val kind=if(name==FILE_NAME) (fileKind(body) ?: invalid()) else null
  integer(body.opt("reqId"),1L..MAX_SAFE) ?: invalid()
  val uploadId=body.opt("uploadId") as? String ?: invalid()
  if(!UPLOAD_ID.matches(uploadId)) invalid()
  val bodyOwner=body.opt("owner") as? String ?: invalid()
  if(bodyOwner!=owner.lowercase()||!ADDR.matches(bodyOwner)) invalid()
  val peer=body.opt("peer") as? String ?: invalid()
  if(!ADDR.matches(peer)) invalid()
  val total=integer(body.opt("total"),1L..MAX_TOTAL) ?: invalid()
  val digestHex=body.opt("digest") as? String ?: invalid()
  if(!DIGEST.matches(digestHex)) invalid()
  return when(op){
   "begin"->{
    if(meta!=null||uploadId in recent) invalid()
    meta=Meta(uploadId,bodyOwner,peer,total,digestHex,kind)
    buffer=ImageSpool(directory)
    recent.addLast(uploadId)
    if(recent.size>MAX_RECENT) recent.removeFirst()
    JSONObject().put("received",0L)
   }
   "chunk"->{
    requireActive(uploadId,bodyOwner,peer,total,digestHex,kind)
    val offset=integer(body.opt("offset"),0L..MAX_TOTAL) ?: invalid()
    val spool=buffer ?: invalid()
    if(offset!=spool.size().toLong()) invalid()
    val encoded=body.opt("data") as? String ?: invalid()
    val expected=minOf(CHUNK.toLong(),total-spool.size().toLong()).toInt()
    if(expected<=0||encoded.length!=4*((expected+2)/3)) invalid()
    val chunk=try{ Base64.getDecoder().decode(encoded) }catch(e:IllegalArgumentException){ invalid() }
    if(chunk.size!=expected||Base64.getEncoder().encodeToString(chunk)!=encoded) invalid()
    if(!validSlice(chunk,offset==0L,offset+chunk.size==total))invalid()
    spool.append(chunk)
    JSONObject().put("received",spool.size().toLong())
   }
   "finish"->{
    val m=requireActive(uploadId,bodyOwner,peer,total,digestHex,kind)
    val spool=buffer ?: invalid()
    if(spool.size().toLong()!=m.total) invalid()
    val fragmentHash=try {
     if(spool.digest(current)!=m.digest)failed()
     if(!current())stale()
     upload(spool,m.digest)
    }finally { close() }
    if(!current()) stale()
    if(fragmentHash!=m.digest) failed()
    JSONObject().put("received",m.total).put("fragmentHash",fragmentHash)
   }
   "cancel"->{
    requireActive(uploadId,bodyOwner,peer,total,digestHex,kind)
    meta=null
    close()
    JSONObject().put("received",0L)
   }
   else->invalid()
  }
 }
}

internal class ImageSpool(directory: File):AutoCloseable {
 private val f:RandomAccessFile
 init{
  val tmp=File.createTempFile("enc",null,directory)
  f=try{RandomAccessFile(tmp,"rw")}catch(e:Exception){tmp.delete();throw e}
  if(!tmp.delete()){f.close();error("storage")}
 }
 fun append(bytes:ByteArray)=f.write(bytes)
 fun size()=f.length().toInt()
 fun read(offset:Int,n:Int)=ByteArray(n).also{f.seek(offset.toLong());f.readFully(it)}
 fun digest(current:()->Boolean):String {
  val hash=KeccakDigest(256)
  var offset=0
  while(offset<size()){
   check(current())
   val b=read(offset,minOf(size()-offset,65536));hash.update(b,0,b.size);offset+=b.size
  }
  return "0x"+ByteArray(32).also{hash.doFinal(it,0)}.joinToString(""){"%02x".format(it)}
 }
 override fun close()=f.close()
}

internal class ImageTicket(body:JSONObject,val owner:String,val valid:()->Boolean){
 private val binding=(listOf("owner","peer","digest","total","uploadId")+(if(body.has("kind")) listOf("kind") else emptyList())).associateWith{body.opt(it)}
 private val deadline=System.nanoTime()+300_000_000_000L
 private var active:HttpsURLConnection?=null
 @Volatile private var stopped=false
 fun matches(body:JSONObject)=binding.all{it.value==body.opt(it.key)}
 fun current()=!stopped && System.nanoTime()-deadline<0 && valid()
 @Synchronized fun attach(conn:HttpsURLConnection){check(current());active=conn}
 fun abort(){val c=synchronized(this){stopped=true;active.also{active=null}};c?.disconnect()}
}

internal class ImageWire(private val ticket:ImageTicket){
 private fun request(url:String, form:ByteArray?, boundary:String):JSONObject {
  val c=URL(url).openConnection() as HttpsURLConnection
  try{
   c.instanceFollowRedirects=false;c.useCaches=false;c.connectTimeout=15000;c.readTimeout=40000
   if(form!=null){
    c.requestMethod="POST";c.doOutput=true;c.setFixedLengthStreamingMode(form.size)
    c.setRequestProperty("Content-Type","multipart/form-data; boundary="+boundary)
   }
   ticket.attach(c)
   if(form!=null){check(ticket.current());c.outputStream.use{it.write(form)}}
   check(ticket.current() && c.responseCode in 200..299 && c.url.toString()==url)
   val data=java.io.ByteArrayOutputStream()
   c.inputStream.use { stream ->
    val b=ByteArray(2048)
    while(true){
     val n=stream.read(b);if(n<0)break
     check(data.size()+n<=16384);data.write(b,0,n)
    }
   }
   return JSONObject(data.toString("UTF-8"))
  }finally{c.disconnect()}
 }
 fun upload(spool:ImageSpool,hash:String,signSelf:()->String,exchange:(String,ByteArray?,String)->JSONObject=::request):String {
  check(ticket.current());val signature=signSelf()
  check(signature.isNotBlank() && ticket.current())
  val fields=mapOf("wallet" to ticket.owner,"signMessage" to signature,"hash" to hash)
  val base="https://ipfs.conet.network/api/storageFragmentChunk"
  fun call(url:String,form:ByteArray?=null,b:String=""):JSONObject {
   check(ticket.current());val r=exchange(url,form,b)
   check(ticket.current() && r.opt("ok")==true && (!r.has("hash")||r.opt("hash")==hash));return r
  }
  val size=spool.size()
  fun number(r:JSONObject,k:String):Int {
   val n=r.opt(k);check(n is Int || n is Long)
   return (n as Number).toLong().also{check(it in 0L..size.toLong())}.toInt()
  }
  fun status():Int {
   val r=call(base+"Status?"+fields.entries.joinToString("&"){it.key+"="+URLEncoder.encode(it.value,"UTF-8")})
   val received=number(r,"received")
   check(if(r.isNull("totalSize"))received==0 else number(r,"totalSize")==size)
   check(r.opt("complete")== (received==size))
   return received
  }
  var offset=status()
  if(offset==size)return hash
  while(offset<size){
   check(ticket.current())
   val end=minOf(size,offset+524288)
   val b=java.util.UUID.randomUUID().toString()
   val out=java.io.ByteArrayOutputStream()
   fun put(v:String)=out.write(v.toByteArray(Charsets.UTF_8))
   (fields + mapOf("totalSize" to size.toString(),"offset" to offset.toString())).forEach{(k,v)->
    put("--$b\r\nContent-Disposition: form-data; name=\"$k\"\r\n\r\n$v\r\n")
   }
   put("--$b\r\nContent-Disposition: form-data; name=\"chunk\"; filename=\"file-fragment.chunk\"\r\nContent-Type: application/octet-stream\r\n\r\n")
   out.write(spool.read(offset,end-offset));put("\r\n--$b--\r\n")
   val reply=call(base,out.toByteArray(),b)
   check(number(reply,"received")==end)
   val done=reply.opt("complete")
   check(done is Boolean && done==(end==size))
   check(!reply.has("totalSize") || number(reply,"totalSize")==size)
   if(done){check(ticket.current());return hash}
   offset=end
  }
  error("upload incomplete")
 }
}

// Each instance belongs to one main document. Revocation never queues behind upload.
class ChatImageDocument internal constructor(private val documentCurrent:()->Boolean, private val name:String) {
 constructor(documentCurrent:()->Boolean) : this(documentCurrent, ChatImageUpload.NAME)
 // The chatFileUpload lane of the same document: its own tickets, reqId set and engine. Null on the file lane itself.
 internal val fileLane: ChatImageDocument? =
  if(name==ChatImageUpload.NAME) ChatImageDocument(documentCurrent, ChatImageUpload.FILE_NAME) else null
 // The chatFileUpload kind "voice" lane of the same document: separate tickets, reqId set and engine from the PDF and video lane.
 internal val voiceLane: ChatImageDocument? =
  if(name==ChatImageUpload.NAME) ChatImageDocument(documentCurrent, ChatImageUpload.FILE_NAME) else null
 // Chooses the lane of a command body: exactly the string "voice" goes to the voice lane; every other file kind, missing or wrong, stays on the file lane and is refused there.
 internal fun laneFor(type:Any?, kind:Any?): ChatImageDocument? = when(type){
  ChatImageUpload.NAME -> this
  ChatImageUpload.FILE_NAME -> if(kind=="voice") voiceLane else fileLane
  else -> null
 }
 private val worker=java.util.concurrent.Executors.newSingleThreadExecutor()
 private val seen=HashSet<Long>()
 private var transfer:ChatImageUpload?=null
 private var job:ImageTicket?=null
 @Volatile private var closed=false
 fun active()=!closed && documentCurrent()
 @Synchronized fun invalidate() {
  if(closed)return
  closed=true
  job?.abort(); job=null
  worker.execute{transfer?.close();transfer=null}
  worker.shutdown()
  fileLane?.invalidate()
  voiceLane?.invalidate()
 }
 @Synchronized internal fun process(directory:File,body:JSONObject,account:String,current:()->Boolean,
                                   sign:()->String,reply:(JSONObject?)->Unit){
  val rid=body.opt("reqId")
  if(!active() || (rid !is Int && rid !is Long) || seen.size>=65536 || !seen.add((rid as Number).toLong())){
   reply(null);return
  }
  if(job?.current()==false){
   job?.abort();job=null
   worker.execute{transfer?.close();transfer=null}
  }
  val op=body.opt("op")
  if(op=="begin"){
   if(job!=null){reply(null);return}
   job=ImageTicket(body,account){active() && current()}
  }
  val token=job
  if(token==null || !token.matches(body) || token.owner!=account){reply(null);return}
  if(op=="cancel"){
   if(!ChatImageUpload.isCancel(body,name)){reply(null);return}
   job=null;token.abort()
   worker.execute{transfer?.close();transfer=null}
   reply(JSONObject().put("received",0));return
  }
  worker.execute{
   val engine=transfer ?: ChatImageUpload(directory,name).also{transfer=it}
   val answer=runCatching {
    engine.handle(body, account, {token.current() && current()}) { spool, hash ->
     ImageWire(token).upload(spool,hash,sign)
    }
   }.getOrNull()
   val valid=synchronized(this){
    val valid=job===token && token.current()
    if(job===token && (answer==null || op=="finish")){
     job=null
     if(answer==null){engine.close();transfer=null}
    }
    valid
   }
   if(valid && current()) reply(answer)
  }
 }
}
