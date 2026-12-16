package network.conet.chat

import java.nio.file.Files
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.bouncycastle.crypto.digests.KeccakDigest

class ChatImageUploadTest {
 private val root=Files.createTempDirectory("img").toFile().apply{deleteOnExit()}
 private val owner="0x"+"a".repeat(40)
 private val peer="0x"+"b".repeat(40)
 private val bytes=("data:application/octet-stream;base64,"+Base64.getEncoder().encodeToString(ByteArray(412345){it.toByte()})).toByteArray()
 private fun digest(b:ByteArray):String{
  val h=KeccakDigest(256);h.update(b,0,b.size)
  return "0x"+ByteArray(32).also{h.doFinal(it,0)}.joinToString(""){"%02x".format(it)}
 }
 private val hash=digest(bytes)
 private var rid=0
 private fun cmd(op:String)=JSONObject().put("op",op).put("type",ChatImageUpload.NAME).put("reqId",++rid)
  .put("uploadId","a".repeat(32)).put("owner",owner).put("peer",peer).put("total",bytes.size).put("digest",hash)
 private fun chunk(i:Int,b:ByteArray=bytes)=cmd("chunk").put("offset",i).put("data",Base64.getEncoder().encodeToString(b.copyOfRange(i,minOf(i+32768,b.size))))
 private fun reject(block:()->Unit){assertTrue(runCatching(block).isFailure)}
 private fun run(e:ChatImageUpload,c:JSONObject,valid:Boolean=true)=e.handle(c,owner,{valid}){_,_->error("upload forbidden")}
 @Test fun multi(){
  val e=ChatImageUpload(root)
  run(e,cmd("begin"))
  for(i in bytes.indices step 32768)assertEquals(minOf(i+32768,bytes.size),run(e,chunk(i)).getInt("received"))
  val r=e.handle(cmd("finish"),owner,{true}){f,h->
   assertEquals(hash,h);assertArrayEquals(bytes,f.read(0,f.size()));h
  }
  assertEquals(hash,r.getString("fragmentHash"))
  reject{run(e,cmd("finish"))};reject{run(e,cmd("begin"))}
 }
 @Test fun wrongTail(){
  val bad=bytes.clone();bad[bad.lastIndex]='!'.code.toByte()
  ChatImageUpload(root).use{e->
   run(e,cmd("begin"))
   for(i in bytes.indices step 32768)if(i+32768>=bytes.size)reject{run(e,chunk(i,bad))}else run(e,chunk(i,bad))
  }
 }
 @Test fun invalid(){
  ChatImageUpload(root).use{e->
   for(c in listOf(cmd("begin").put("owner",peer),cmd("begin").put("url","invalid"),cmd("begin").put("message","X"),cmd("begin").put("total",true),cmd("begin").put("total",251658241)))reject{run(e,c)}
   reject{run(e,cmd("begin"),false)}
   run(e,cmd("begin"));reject{run(e,chunk(32768))};reject{run(e,chunk(0).put("peer",owner))}
   run(e,chunk(0));reject{run(e,chunk(0))};reject{run(e,cmd("finish"))}
   run(e,cmd("cancel")); reject{run(e,chunk(32768))}
  }
 }
 @Test fun badDigest(){
  val e=ChatImageUpload(root)
  run(e,cmd("begin"))
  val bad=bytes.clone();bad[99]='A'.code.toByte()
  for(i in bytes.indices step 32768)run(e,chunk(i,bad))
  var hits=0
  reject{e.handle(cmd("finish"),owner,{true}){_,h->hits++;h}}
  assertEquals(0,hits)
 }
 @Test fun cancellationDuringFinish(){
  val d=ChatImageDocument{true}
  var completions=0
  var signs=0
  val a=CountDownLatch(1);val b=CountDownLatch(1)
  fun send(c:JSONObject){
   val done=CountDownLatch(1)
   d.process(root,c,owner,{true},{ signs++;a.countDown();b.await(2,TimeUnit.SECONDS);"unused" }){
    assertNotNull(it);completions++;done.countDown()
   }
   if(c.opt("op")!="finish")assertTrue(done.await(3,TimeUnit.SECONDS))
  }
  send(cmd("begin"));for(i in bytes.indices step 32768)send(chunk(i))
  send(cmd("finish"));assertTrue(a.await(3,TimeUnit.SECONDS));val before=completions
  send(cmd("cancel"));b.countDown();d.invalidate()
  assertEquals(1,signs);assertEquals(before+1,completions)
 }
 @Test fun wire(){
  ImageSpool(root).use{f->
   f.append(bytes)
   for(mode in listOf("success","cancel","missing","locked")){
    val ticket=ImageTicket(cmd("finish"),owner){mode!="locked"}
    var calls=0;var signs=0
    val result=runCatching{ImageWire(ticket).upload(f,hash,{signs++;"synthetic"}){url,body,_->
     assertTrue(url.startsWith("https://ipfs.conet.network/api/storageFragmentChunk"))
     calls++
     if(calls==2 && mode=="cancel")ticket.abort()
     val n=when(calls){1->0;2->524288;else->f.size()}
     if(mode=="missing")JSONObject().put("ok",true) else
      JSONObject().put("ok",true).put("received",n).put("complete",n==f.size()).put("totalSize",f.size())
    }}
    assertEquals(mode=="success",result.isSuccess)
    assertEquals(if(mode=="locked")0 else 1,signs)
    assertEquals(when(mode){"success"->3;"cancel"->2;"missing"->1;else->0},calls)
   }
  }
 }
}
