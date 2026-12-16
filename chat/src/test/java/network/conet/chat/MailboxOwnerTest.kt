package network.conet.chat

import network.conet.chat.nativekey.NativeSessionState
import network.conet.chat.nativekey.AccountPointerEvents
import org.junit.Assert.*
import org.junit.Test
import org.json.JSONObject

class MailboxOwnerTest {
    @Test fun routeAndEpoch(){
        val account = "0x"+"a".repeat(40)
        val other = "0x"+"b".repeat(40)
        val signer = BeamioConetChatSignBroker
        val cls = BeamioConetChatModule::class.java
        val field = cls.getDeclaredField("session").apply { isAccessible=true }
        val factory=cls.declaredClasses.single{it.simpleName=="ProbeReply"}.declaredConstructors.single().apply{isAccessible=true}
        val key=ByteArray(32).apply{this[31]=1}
        val event=JSONObject().put("event",JSONObject().put("type","ack").put("ok",true))
        val deny=JSONObject().put("event",JSONObject().put("type","ack").put("ok",false))
        var calls=0
        val receive:(JSONObject)->Unit={calls++}
        @Suppress("UNCHECKED_CAST")
        fun caller()=factory.newInstance(receive) as (JSONObject)->Unit
        try {
            assertTrue(MailboxProbe.NAME in BeamioConetChatModule.REPLY_ONLY_COMMANDS)
            AccountPointerEvents.notifyChanged(account)
            val session=BeamioConetChatModule.Session().apply{eoa=account}
            field.set(BeamioConetChatModule,session)
            NativeSessionState.markReady(account)
            signer.setNativeSigner(key)
            val first=caller()
            first(event);assertEquals(1,calls)
            first(deny);assertEquals(2,calls)
            signer.clearNativeSigner()
            first(event);assertEquals(2,calls)
            signer.setNativeSigner(key)
            first(event);assertEquals(2,calls)
            val second=caller()
            AccountPointerEvents.notifyChanged(other)
            AccountPointerEvents.notifyChanged(account)
            second(event);second(deny);assertEquals(2,calls)
            val replacement=BeamioConetChatModule.Session().apply{eoa=account}
            field.set(BeamioConetChatModule,replacement)
            val third=caller()
            third(event);assertEquals(3,calls)
            field.set(BeamioConetChatModule,BeamioConetChatModule.Session().apply{eoa=account})
            third(event);third(deny);assertEquals(3,calls)
            val last=caller()
            NativeSessionState.reset()
            last(event);assertEquals(3,calls)
        }finally{
            field.set(BeamioConetChatModule,null);signer.clearNativeSigner()
            NativeSessionState.reset();AccountPointerEvents.notifyChanged();key.fill(0)
        }
    }
}
