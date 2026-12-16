package network.conet.chat

import network.conet.chat.nativekey.EventRouter
import network.conet.chat.nativekey.NoKeyGate
import network.conet.chat.nativekey.WalletAddress
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class MailboxProbeTest {
    private val addr = "0x" + "a".repeat(40)
    private val signature = "0x" + "e".repeat(130)
    private fun body(kind: String = "wallet_online_query") = JSONObject()
        .put("type", MailboxProbe.NAME).put("reqId","r").put("command",kind)
        .put("targetWallet",addr).put("timestamp",123)
    @Test fun registered() {
        assertTrue(BridgeCommandTable.isRegistered(MailboxProbe.NAME))
        assertTrue(BeamioConetChatProtocol.CAPABILITIES.contains("mailbox.probe.sign.v1"))
        assertEquals("no_key", NoKeyGate.answerFor(MailboxProbe.NAME, NoKeyGate.Gate.G0))
        assertEquals("not_ready", NoKeyGate.answerFor(MailboxProbe.NAME, NoKeyGate.Gate.G1))
        assertEquals("dispatch", NoKeyGate.answerFor(MailboxProbe.NAME, NoKeyGate.Gate.G2))
        assertNotNull(NoKeyGate.storageAnswer(MailboxProbe.NAME,null))
    }
    @Test fun positive() {
        for (kind in listOf("wallet_online_query", "wallet_native_wake_query")) {
            var calls=0
            val r=MailboxProbe.reply(body(kind),"r",addr,{true}) { text ->
                assertEquals("""{"command":"$kind","walletAddress":"$addr","targetWallet":"$addr","timestamp":123}""",text)
                calls++;signature
            }
            assertEquals(1,calls)
            assertTrue(r.getBoolean("ok"))
            assertEquals("r",r.getString("reqId"))
            assertEquals(signature,r.getJSONObject("result").getString("signature"))
        }
    }
    @Test fun malformed() {
        val invalid=listOf(body("send"),body().put("type","send"),body().put("walletAddress",addr),
            body().put("message","value"),body().put("targetWallet",addr+"\n"),
            body().put("targetWallet",true),body().put("args",JSONObject())) +
            listOf(true,0L,1.25,"123",9007199254740992L).map{body().put("timestamp",it)}
        for(b in invalid){
            val r=MailboxProbe.reply(b,"r",addr,{true}){fail("unexpected signer");null}
            assertEquals("bad_request",r.getString("error"))
            assertFalse(r.has("result"))
        }
    }
    @Test fun stale() {
        var active=false
        fun sign()=MailboxProbe.reply(body(),"r",addr,{active}){if(!active)fail("locked");active=false;signature}
        assertFalse(sign().getBoolean("ok"))
        active=true
        assertFalse(sign().has("result"))
        assertFalse(MailboxProbe.reply(body(),"r",addr,{true}){null}.has("result"))
        assertFalse(MailboxProbe.reply(body(),"r",addr,{true}){"short"}.has("result"))
    }
    @Test fun originalReceiver() {
        val router=EventRouter()
        var other=0
        var own=0
        val event=JSONObject().put("type","ack").put("reqId","r")
        router.events={other++}
        router.command(true,{own++},"r"){
            assertNull(router.replyFor(JSONObject().put("type","ack").put("reqId","s")))
            router.replyFor(event)!!.invoke(event)
            assertNull(router.replyFor(event))
        }
        assertEquals(0,other)
        router.events!!.invoke(event)
        assertEquals(1,other)
        assertEquals(1,own)
    }
    @Test fun signerEpoch() {
        val broker=BeamioConetChatSignBroker
        val key=ByteArray(32).apply{this[31]=1}
        val owner=WalletAddress.fromPrivateKey(key)!!
        try {
            broker.setNativeSigner(key)
            val token=broker.probeSignerEpoch
            fun run()=MailboxProbe.reply(body(),"r",owner,{true}){broker.signCurrentProbe(token,owner,it)}
            assertTrue(run().getBoolean("ok"))
            broker.clearNativeSigner()
            assertFalse(run().has("result"))
            broker.setNativeSigner(key)
            assertFalse(run().has("result"))
            assertFalse(MailboxProbe.reply(body(),"r",addr,{true}){broker.signCurrentProbe(broker.probeSignerEpoch,addr,it)}.getBoolean("ok"))
        }finally{broker.clearNativeSigner();key.fill(0)}
    }
}
