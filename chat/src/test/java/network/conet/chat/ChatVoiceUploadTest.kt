package network.conet.chat

import java.nio.file.Files
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.bouncycastle.crypto.digests.KeccakDigest

// chatFileUpload with kind "voice" (chat.voiceUpload.v1): synthetic bytes and a fake transport only. No network, no device.
// The voice lane is a separate lane of the same document: its own ticket, reqId set and engine.
class ChatVoiceUploadTest {
 private val root=Files.createTempDirectory("voicetest").toFile().apply{deleteOnExit()}
 private val owner="0x"+"a".repeat(40)
 private val peer="0x"+"b".repeat(40)
 private val head="data:application/octet-stream;base64,"
 private fun dataUrl(content:ByteArray):ByteArray=(head+Base64.getEncoder().encodeToString(content)).toByteArray(Charsets.US_ASCII)
 // About 160 KB of plaintext: the encrypted data URL spans several 32 KiB chunks.
 private val voice=dataUrl(ByteArray(160*1024){(it*13+5).toByte()})
 private val pdf=dataUrl(ByteArray(40001){(it*3).toByte()})
 private val pdfId="c".repeat(32)
 private fun digest(b:ByteArray):String{
  val h=KeccakDigest(256);h.update(b,0,b.size)
  return "0x"+ByteArray(32).also{h.doFinal(it,0)}.joinToString(""){"%02x".format(it)}
 }
 private var rid=0
 private fun cmd(op:String, kind:Any?="voice", payload:ByteArray=voice, uploadId:String="a".repeat(32)):JSONObject{
  val c=JSONObject().put("op",op).put("type",ChatImageUpload.FILE_NAME).put("reqId",++rid)
   .put("uploadId",uploadId).put("owner",owner).put("peer",peer).put("total",payload.size).put("digest",digest(payload))
  if(kind!=null) c.put("kind",kind)
  return c
 }
 private fun slice(payload:ByteArray,i:Int):ByteArray=payload.copyOfRange(i,minOf(i+32768,payload.size))
 private fun chunk(i:Int, kind:Any?="voice", payload:ByteArray=voice, data:ByteArray=payload, uploadId:String="a".repeat(32)):JSONObject=
  cmd("chunk",kind,payload,uploadId).put("offset",i).put("data",Base64.getEncoder().encodeToString(slice(data,i)))
 private fun reject(block:()->Unit){assertTrue("expected a refusal",runCatching(block).isFailure)}
 private fun run(e:ChatImageUpload,c:JSONObject,valid:Boolean=true,account:String=owner):JSONObject=
  e.handle(c,account,{valid}){_,_->error("upload forbidden")}

 // Positive: begin, chunks and finish succeed; the upload sees exactly the verified bytes and their digest.
 @Test fun voiceBeginChunkFinishSucceedsWithVerifiedBytes(){
  val e=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  run(e,cmd("begin"))
  for(i in voice.indices step 32768) assertEquals(minOf(i+32768,voice.size),run(e,chunk(i)).getInt("received"))
  var seen:ByteArray?=null
  var seenHash:String?=null
  val r=e.handle(cmd("finish"),owner,{true}){f,h->seen=f.read(0,f.size());seenHash=h;h}
  assertEquals(digest(voice),r.getString("fragmentHash"))
  assertEquals(digest(voice),seenHash)
  assertArrayEquals(voice,seen)
  reject{run(e,cmd("finish"))}
 }

 // Negative: the kind is exactly "voice". Lookalikes, a missing kind and wrong types are refused; the fixed value is accepted.
 @Test fun voiceKindIsExactAndLookalikesRefused(){
  val e=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  for(bad in listOf("Voice","audio","VOICE","voice ","")) reject{run(e,cmd("begin",bad))}
  reject{run(e,cmd("begin",null))}
  reject{run(e,cmd("begin",1))}
  assertEquals("voice",ChatImageUpload.fileKind(JSONObject().put("kind","voice")))
  assertNull(ChatImageUpload.fileKind(JSONObject().put("kind","Voice")))
  assertNull(ChatImageUpload.fileKind(JSONObject().put("kind","audio")))
 }

 // Negative: the image command never takes a kind, voice included.
 @Test fun imageLaneRefusesKindVoice(){
  val img=ChatImageUpload(root)
  reject{run(img,cmd("begin").put("type",ChatImageUpload.NAME))}
 }

 // Negative: the kind bound at begin cannot change on a chunk, and a missing kind on a chunk is refused.
 @Test fun voiceKindCannotSwitchMidTransfer(){
  val e=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  run(e,cmd("begin"))
  reject{run(e,chunk(0,"pdf"))}
  reject{run(e,chunk(0,null))}
  assertEquals(32768,run(e,chunk(0)).getInt("received"))
 }

 // Negative: owner and peer stay bound to the begin; a body that names another account is refused.
 @Test fun voiceOwnerAndPeerAreBound(){
  val e=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  reject{run(e,cmd("begin"),account=peer)}
  run(e,cmd("begin"))
  reject{run(e,chunk(0).put("peer",owner))}
  reject{run(e,chunk(0).put("owner",peer),account=peer)}
  assertEquals(32768,run(e,chunk(0)).getInt("received"))
 }

 // Negative: a session that is no longer current refuses begin and chunks.
 @Test fun voiceStaleSessionRefused(){
  reject{run(ChatImageUpload(root,ChatImageUpload.FILE_NAME),cmd("begin"),valid=false)}
  val e=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  run(e,cmd("begin"))
  reject{run(e,chunk(0),valid=false)}
  assertEquals(32768,run(e,chunk(0)).getInt("received"))
 }

 // Negative: broken base64 of the right length, a chunk that starts past the end (out of order) and a duplicate are refused.
 @Test fun voiceBrokenBase64AndOutOfOrderRefused(){
  val e=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  run(e,cmd("begin"))
  val good=Base64.getEncoder().encodeToString(slice(voice,0))
  reject{run(e,chunk(0).put("data",good.replaceRange(100,101,"!")))}
  reject{run(e,chunk(32768))}
  assertEquals(32768,run(e,chunk(0)).getInt("received"))
  reject{run(e,chunk(0))}
  assertEquals(65536,run(e,chunk(32768)).getInt("received"))
 }

 // Negative: a chunk whose total or digest differs from the begin is refused.
 @Test fun voiceTotalAndDigestMismatchRefused(){
  val e=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  run(e,cmd("begin"))
  reject{run(e,chunk(0).put("total",voice.size+1))}
  reject{run(e,chunk(0).put("digest","0x"+"1".repeat(64)))}
  assertEquals(32768,run(e,chunk(0)).getInt("received"))
 }

 // Negative: bytes that differ from the declared digest fail at finish, and the upload is never called.
 @Test fun voiceTamperedBytesFailBeforeUpload(){
  val e=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  val bad=voice.clone(); bad[99]=if(bad[99]==65.toByte()) 66.toByte() else 65.toByte()
  run(e,cmd("begin"))
  for(i in voice.indices step 32768) run(e,chunk(i,data=bad))
  var hits=0
  reject{e.handle(cmd("finish"),owner,{true}){_,_->hits++;"0x"+"0".repeat(64)}}
  assertEquals(0,hits)
 }

 // Negative: a finish that arrives after cancel is refused and uploads nothing; the uploadId stays spent.
 @Test fun voiceLateFinishAfterCancelRefused(){
  val e=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  run(e,cmd("begin"))
  run(e,cmd("cancel"))
  var hits=0
  reject{e.handle(cmd("finish"),owner,{true}){_,_->hits++;"0x"+"0".repeat(64)}}
  assertEquals(0,hits)
  reject{run(e,cmd("begin"))}
 }

 // ---- Document lanes: separate tickets, reqId sets and engines. Synchronous helper, 3 s limit.

 private fun ask(lane:ChatImageDocument, c:JSONObject, sign:()->String={"synthetic"}):JSONObject?{
  val latch=CountDownLatch(1);var out:JSONObject?=null
  lane.process(root,c,owner,{true},sign){out=it;latch.countDown()}
  assertTrue(latch.await(3,TimeUnit.SECONDS))
  return out
 }

 // Routing: a file command whose kind is exactly "voice" goes to the voice lane; every other kind stays on the file lane.
 @Test fun laneRoutingSendsOnlyExactVoiceToTheVoiceLane(){
  val d=ChatImageDocument{true}
  assertNotSame(d.fileLane,d.voiceLane)
  assertSame(d.voiceLane,d.laneFor(ChatImageUpload.FILE_NAME,"voice"))
  assertSame(d.fileLane,d.laneFor(ChatImageUpload.FILE_NAME,"pdf"))
  assertSame(d.fileLane,d.laneFor(ChatImageUpload.FILE_NAME,"video"))
  for(k in listOf<Any?>("Voice","audio",null,1)) assertSame(d.fileLane,d.laneFor(ChatImageUpload.FILE_NAME,k))
  assertSame(d,d.laneFor(ChatImageUpload.NAME,null))
  assertNull(d.laneFor("other","voice"))
  d.invalidate()
 }

 // Positive: a voice upload and a PDF upload run at the same time on their own lanes, chunks interleaved.
 @Test fun voiceAndPdfRunInParallelOnTheirOwnLanes(){
  val d=ChatImageDocument{true}
  val pdfLane=d.fileLane!!
  val voiceLane=d.voiceLane!!
  assertNotNull(ask(pdfLane,cmd("begin","pdf",pdf,pdfId)))
  assertNotNull(ask(voiceLane,cmd("begin")))
  val pdfOffsets=(0 until pdf.size step 32768).toList()
  val voiceOffsets=(0 until voice.size step 32768).toList()
  for(k in 0 until maxOf(pdfOffsets.size,voiceOffsets.size)){
   pdfOffsets.getOrNull(k)?.let{assertEquals(minOf(it+32768,pdf.size),ask(pdfLane,chunk(it,"pdf",pdf,uploadId=pdfId))!!.getInt("received"))}
   voiceOffsets.getOrNull(k)?.let{assertEquals(minOf(it+32768,voice.size),ask(voiceLane,chunk(it))!!.getInt("received"))}
  }
  d.invalidate()
 }

 // Negative: a second voice begin while one is running is refused on the same lane.
 @Test fun secondVoiceBeginOnSameLaneRefused(){
  val d=ChatImageDocument{true}
  val v=d.voiceLane!!
  assertNotNull(ask(v,cmd("begin")))
  assertNull(ask(v,cmd("begin").put("uploadId","b".repeat(32))))
  d.invalidate()
 }

 // Negative: cancelling the voice upload leaves the PDF running, and cancelling the PDF leaves a new voice upload running.
 @Test fun cancelOnOneLaneLeavesTheOtherRunning(){
  val d=ChatImageDocument{true}
  val pdfLane=d.fileLane!!
  val voiceLane=d.voiceLane!!
  assertNotNull(ask(pdfLane,cmd("begin","pdf",pdf,pdfId)))
  assertNotNull(ask(voiceLane,cmd("begin")))
  assertNotNull(ask(voiceLane,chunk(0)))
  assertNotNull(ask(voiceLane,cmd("cancel")))
  assertNotNull(ask(pdfLane,chunk(0,"pdf",pdf,uploadId=pdfId)))
  assertNotNull(ask(voiceLane,cmd("begin").put("uploadId","b".repeat(32))))
  assertNotNull(ask(pdfLane,cmd("cancel","pdf",pdf,pdfId)))
  assertEquals(32768,ask(voiceLane,chunk(0,uploadId="b".repeat(32)))!!.getInt("received"))
  d.invalidate()
 }

 // Negative: a reqId already used on the voice lane is not answered again.
 @Test fun voiceReqIdIsNotReused(){
  val d=ChatImageDocument{true}
  val v=d.voiceLane!!
  assertNotNull(ask(v,cmd("begin").put("reqId",9100)))
  assertNull(ask(v,chunk(0).put("reqId",9100)))
  d.invalidate()
 }

 // Negative: invalidating the document closes both lanes and no late answer comes from either.
 @Test fun invalidateClosesBothLanesWithoutLateAnswers(){
  val d=ChatImageDocument{true}
  val pdfLane=d.fileLane!!
  val voiceLane=d.voiceLane!!
  assertNotNull(ask(voiceLane,cmd("begin")))
  assertNotNull(ask(pdfLane,cmd("begin","pdf",pdf,pdfId)))
  d.invalidate()
  assertFalse(voiceLane.active())
  assertFalse(pdfLane.active())
  assertNull(ask(voiceLane,chunk(0)))
  assertNull(ask(pdfLane,chunk(0,"pdf",pdf,uploadId=pdfId)))
 }

 // ---- Wire: the signing stub receives only the owner address; a complete status returns the same hash without any chunk.

 private fun spoolOf(bytes:ByteArray):ImageSpool{val s=ImageSpool(root);s.append(bytes);return s}

 // Positive: an incomplete status is followed by one POST; the fields carry the owner only and the verified hash comes back.
 @Test fun voiceWireSendsOwnAccountOnlyAndReturnsVerifiedHash(){
  val h=digest(voice)
  val ticket=ImageTicket(cmd("finish"),owner){true}
  var signs=0
  var posts=0
  val urls=mutableListOf<String>()
  val out=ImageWire(ticket).upload(spoolOf(voice),h,{signs++;"sig"}){url,form,_->
   urls+=url
   if(form==null) JSONObject().put("ok",true).put("received",0).put("complete",false)
   else{
    posts++
    JSONObject().put("ok",true).put("received",voice.size).put("totalSize",voice.size).put("complete",true).put("hash",h)
   }
  }
  assertEquals(h,out)
  assertEquals(1,signs)
  assertEquals(1,posts)
  assertEquals(1,urls.count{it.contains("Status?")&&it.contains("wallet="+owner)})
  assertFalse(urls.any{it.contains(peer)})
 }

 // Retry: a status that already reports the upload complete returns the same hash and sends no chunk.
 @Test fun voiceRetryWithCompleteStatusSendsNoChunk(){
  val h=digest(voice)
  val ticket=ImageTicket(cmd("finish"),owner){true}
  var posts=0
  val out=ImageWire(ticket).upload(spoolOf(voice),h,{"sig"}){_,form,_->
   if(form!=null) posts++
   JSONObject().put("ok",true).put("received",voice.size).put("totalSize",voice.size).put("complete",true)
  }
  assertEquals(h,out)
  assertEquals(0,posts)
 }

 // Capability: the voice name is declared right after the file name, once.
 @Test fun voiceCapabilityIsDeclaredRightAfterFileCapability(){
  assertEquals("chat.voiceUpload.v1",ChatImageUpload.VOICE_CAPABILITY)
  val names=BeamioConetChatProtocol.CAPABILITIES
  assertEquals(names.indexOf(ChatImageUpload.FILE_CAPABILITY)+1,names.indexOf(ChatImageUpload.VOICE_CAPABILITY))
  assertEquals(names.size,names.toSet().size)
 }
}
