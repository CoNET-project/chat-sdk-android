package network.conet.chat

import java.nio.file.Files
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.bouncycastle.crypto.digests.KeccakDigest

// chatFileUpload (chat.fileUpload.v1): synthetic payloads only. Upload is a stub at engine level; process-level cases
// never reach the signing or the wire (a tampered payload fails the digest first).
class ChatFileUploadTest {
 private val root=Files.createTempDirectory("filetest").toFile().apply{deleteOnExit()}
 private val owner="0x"+"a".repeat(40)
 private val peer="0x"+"b".repeat(40)
 private val head="data:application/octet-stream;base64,"
 private fun dataUrl(content:ByteArray):ByteArray=(head+Base64.getEncoder().encodeToString(content)).toByteArray(Charsets.US_ASCII)
 private val pdf=dataUrl(ByteArray(412345){it.toByte()})
 private val video=dataUrl(ByteArray(70001){(it*7).toByte()})
 private fun digest(b:ByteArray):String{
  val h=KeccakDigest(256);h.update(b,0,b.size)
  return "0x"+ByteArray(32).also{h.doFinal(it,0)}.joinToString(""){"%02x".format(it)}
 }
 private var rid=0
 private fun cmd(op:String, kind:String="pdf", payload:ByteArray=pdf):JSONObject=JSONObject().put("op",op).put("type",ChatImageUpload.FILE_NAME)
  .put("reqId",++rid).put("kind",kind).put("uploadId","a".repeat(32)).put("owner",owner).put("peer",peer)
  .put("total",payload.size).put("digest",digest(payload))
 private fun slice(payload:ByteArray,i:Int):ByteArray=payload.copyOfRange(i,minOf(i+32768,payload.size))
 private fun chunk(i:Int, kind:String="pdf", payload:ByteArray=pdf, data:ByteArray=payload):JSONObject=cmd("chunk",kind,payload)
  .put("offset",i).put("data",Base64.getEncoder().encodeToString(slice(data,i)))
 private fun noKind(c:JSONObject):JSONObject=c.also{it.remove("kind")}
 private fun reject(block:()->Unit){assertTrue("expected a refusal",runCatching(block).isFailure)}
 private fun run(e:ChatImageUpload,c:JSONObject,valid:Boolean=true,account:String=owner):JSONObject=
  e.handle(c,account,{valid}){_,_->error("upload forbidden")}

 private fun fullFlow(kind:String, payload:ByteArray){
  val e=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  run(e,cmd("begin",kind,payload))
  for(i in payload.indices step 32768) assertEquals(minOf(i+32768,payload.size),run(e,chunk(i,kind,payload)).getInt("received"))
  val r=e.handle(cmd("finish",kind,payload),owner,{true}){f,h->
   assertEquals(digest(payload),h);assertArrayEquals(payload,f.read(0,f.size()));h
  }
  assertEquals(digest(payload),r.getString("fragmentHash"))
  reject{run(e,cmd("finish",kind,payload))};reject{run(e,cmd("begin",kind,payload))}
 }

 // Positive: a PDF and a video each run begin, chunks, finish; the stub upload sees the same bytes and digest.
 @Test fun pdfAndVideoFullFlow(){
  fullFlow("pdf",pdf)
  fullFlow("video",video)
 }

 // Negative: kind must be exactly pdf or video; missing, other values and wrong types are refused.
 @Test fun kindIsPdfOrVideoOnly(){
  val e=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  for(bad in listOf("doc","PDF","image/png","","video/mp4")) reject{run(e,cmd("begin",bad))}
  reject{run(e,noKind(cmd("begin")))}
  reject{run(e,cmd("begin").put("kind",1))}
  assertNull(ChatImageUpload.fileKind(JSONObject().put("kind","doc")))
  assertEquals("video",ChatImageUpload.fileKind(JSONObject().put("kind","video")))
 }

 // Negative: the field set is exact; an extra field on begin or on a chunk is refused and does not disturb the session.
 @Test fun fieldSetIsExact(){
  reject{run(ChatImageUpload(root,ChatImageUpload.FILE_NAME),cmd("begin").put("url","x"))}
  val e=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  run(e,cmd("begin"))
  reject{run(e,chunk(0).put("extra",1))}
  assertEquals(32768,run(e,chunk(0)).getInt("received"))
 }

 // Negative: the image and file commands do not cross. A body typed with the other name is refused by each engine.
 @Test fun lanesDoNotCross(){
  reject{run(ChatImageUpload(root),noKind(cmd("begin")).put("type",ChatImageUpload.FILE_NAME))}
  reject{run(ChatImageUpload(root),cmd("begin"))}
  reject{run(ChatImageUpload(root,ChatImageUpload.FILE_NAME),cmd("begin").put("type",ChatImageUpload.NAME))}
  // Positive: the image engine still takes a proper image body.
  run(ChatImageUpload(root),noKind(cmd("begin")).put("type",ChatImageUpload.NAME))
 }

 // Negative: the kind bound at begin cannot change on a chunk.
 @Test fun kindIsBoundAcrossBeginAndChunk(){
  val e=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  run(e,cmd("begin","pdf"))
  reject{run(e,chunk(0,"video"))}
  assertEquals(32768,run(e,chunk(0,"pdf")).getInt("received"))
 }

 // Negative: the body owner must be the signing account, and the peer and owner stay bound to the begin.
 @Test fun ownerAndPeerAreBound(){
  val e=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  reject{run(e,cmd("begin"),account=peer)}
  run(e,cmd("begin"))
  reject{run(e,chunk(0).put("peer",owner))}
  reject{run(e,chunk(0).put("owner",peer),account=peer)}
  assertEquals(32768,run(e,chunk(0)).getInt("received"))
 }

 // Negative: a session that is no longer current refuses begin and chunks.
 @Test fun staleSessionIsRefused(){
  reject{run(ChatImageUpload(root,ChatImageUpload.FILE_NAME),cmd("begin"),valid=false)}
  val e=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  run(e,cmd("begin"))
  reject{run(e,chunk(0),valid=false)}
  assertEquals(32768,run(e,chunk(0)).getInt("received"))
 }

 // Negative: broken base64 of the right length, a gap, a duplicate and a misaligned offset are each refused.
 @Test fun brokenBase64OffsetAndDuplicateRefused(){
  val e=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  run(e,cmd("begin"))
  val good=Base64.getEncoder().encodeToString(slice(pdf,0))
  reject{run(e,chunk(0).put("data",good.replaceRange(100,101,"!")))}
  reject{run(e,chunk(65536))}
  run(e,chunk(0))
  reject{run(e,chunk(0))}
  reject{run(e,chunk(32769))}
  assertEquals(65536,run(e,chunk(32768)).getInt("received"))
 }

 // Negative: a payload whose bytes differ from the declared digest fails at finish, and the upload is never called.
 @Test fun tamperedBytesFailDigestBeforeUpload(){
  val e=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  val bad=pdf.clone(); bad[99]=if(bad[99]==65.toByte()) 66.toByte() else 65.toByte()
  run(e,cmd("begin"))
  for(i in pdf.indices step 32768) run(e,chunk(i,data=bad))
  var hits=0
  reject{e.handle(cmd("finish"),owner,{true}){_,_->hits++;"0x"+"0".repeat(64)}}
  assertEquals(0,hits)
 }

 // Negative: a short upload is refused at finish. The digest of the partial spool does not match either.
 @Test fun shortUploadRefusedAtFinish(){
  val e=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  run(e,cmd("begin"))
  run(e,chunk(0))
  var hits=0
  reject{e.handle(cmd("finish"),owner,{true}){_,_->hits++;"0x"+"0".repeat(64)}}
  assertEquals(0,hits)
 }

 // Positive and negative: "AB" encodes to QUI=. QUJ= decodes to the same two bytes but is not the canonical encoding and is refused.
 @Test fun nonCanonicalBase64TailRefused(){
  val good=(head+"QUI=").toByteArray(Charsets.US_ASCII)
  val bad=(head+"QUJ=").toByteArray(Charsets.US_ASCII)
  val ok=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  run(ok,cmd("begin",payload=good))
  assertEquals(good.size,run(ok,chunk(0,payload=good)).getInt("received"))
  val no=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  run(no,cmd("begin",payload=bad))
  reject{run(no,chunk(0,payload=bad))}
 }

 // Negative: a finished or cancelled upload cannot be reused, and its uploadId stays spent.
 @Test fun uploadIdIsNotReusedAfterCancel(){
  val e=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  run(e,cmd("begin"))
  run(e,cmd("cancel"))
  reject{run(e,cmd("begin"))}
  run(e,cmd("begin").put("uploadId","b".repeat(32)))
 }

 // Negative: a finish that arrives after cancel is refused and uploads nothing.
 @Test fun lateFinishAfterCancelRefused(){
  val e=ChatImageUpload(root,ChatImageUpload.FILE_NAME)
  run(e,cmd("begin"))
  run(e,cmd("cancel"))
  var hits=0
  reject{e.handle(cmd("finish"),owner,{true}){_,_->hits++;"0x"+"0".repeat(64)}}
  assertEquals(0,hits)
 }

 // ---- ChatImageDocument: lanes, reqId sets, session and invalidation. Synchronous helper, 3 s limit.

 private fun ask(d:ChatImageDocument,c:JSONObject,sign:()->String={"synthetic"}):JSONObject?{
  val latch=CountDownLatch(1);var out:JSONObject?=null
  d.process(root,c,owner,{true},sign){out=it;latch.countDown()}
  assertTrue(latch.await(3,TimeUnit.SECONDS))
  return out
 }

 // Positive and negative: the file lane and the image lane keep separate reqId sets, so the same reqId is accepted once on each lane.
 @Test fun laneReqIdSetsAreSeparate(){
  val d=ChatImageDocument{true}
  val img=d
  val file=d.fileLane!!
  assertNotNull(ask(img,noKind(cmd("begin")).put("type",ChatImageUpload.NAME).put("reqId",9001)))
  assertNotNull(ask(file,cmd("begin").put("reqId",9001).put("uploadId","c".repeat(32))))
  assertNull(ask(file,cmd("begin").put("reqId",9001).put("uploadId","d".repeat(32))))
  d.invalidate()
 }

 // Negative: a session that is no longer current refuses the file lane.
 @Test fun fileLaneFollowsDocumentSession(){
  var live=true
  val d=ChatImageDocument{live}
  val file=d.fileLane!!
  live=false
  assertNull(ask(file,cmd("begin")))
 }

 // Negative: invalidating the document closes the file lane as well.
 @Test fun invalidateClosesFileLane(){
  val d=ChatImageDocument{true}
  val file=d.fileLane!!
  assertNotNull(ask(file,cmd("begin")))
  d.invalidate()
  assertFalse(file.active())
  assertNull(ask(file,chunk(0)))
 }

 // Negative: a cancel whose kind is not pdf or video is refused and leaves the upload running.
 @Test fun fileCancelWithBadKindRefused(){
  val d=ChatImageDocument{true}
  val file=d.fileLane!!
  assertNotNull(ask(file,cmd("begin")))
  assertNull(ask(file,cmd("cancel","doc")))
  assertNotNull(ask(file,chunk(0)))
  d.invalidate()
 }

 // Negative: a tampered file fails the digest at finish before any signing or sending. The sign closure throws if it is ever reached.
 @Test fun tamperedFileIsNotSignedOrSent(){
  val d=ChatImageDocument{true}
  val file=d.fileLane!!
  val bad=pdf.clone(); bad[99]=if(bad[99]==65.toByte()) 66.toByte() else 65.toByte()
  assertNotNull(ask(file,cmd("begin")))
  for(i in pdf.indices step 32768) assertNotNull(ask(file,chunk(i,data=bad)))
  var signs=0
  val out=ask(file,cmd("finish")){signs++;throw IllegalStateException("no signing in test")}
  assertNull(out)
  assertEquals(0,signs)
  d.invalidate()
 }
}
