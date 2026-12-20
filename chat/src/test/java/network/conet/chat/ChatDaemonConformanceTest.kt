package network.conet.chat

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * ChatDaemon protocol v1 conformance (Android, JVM part). Reads the shared
 * vectors `spec/chat-daemon-vectors.v1.json` — a copy of the spec's file in
 * `@conet.project/chat-sdk`, the same vectors the TS Worker and chat-sdk-ios
 * test against. Signing and PGP envelopes run in the WebView and are covered by
 * the instrumented `ChatDaemonCryptoConformanceTest`.
 */
class ChatDaemonConformanceTest {
    private val vectors: JSONObject by lazy {
        val stream = javaClass.classLoader!!.getResourceAsStream("chat-daemon-vectors.v1.json")
            ?: error("chat-daemon-vectors.v1.json missing from test resources")
        JSONObject(stream.bufferedReader(Charsets.UTF_8).readText())
    }

    private fun strings(arr: JSONArray): List<String> = (0 until arr.length()).map { arr.getString(it) }

    @Test
    fun helloMatchesVectors() {
        val hello = vectors.getJSONObject("hello")
        val all = strings(hello.getJSONArray("capabilities"))
        val android = hello.getJSONObject("implementations").getJSONObject("android")
        val result = BeamioConetChatProtocol.helloResult()
        assertEquals(vectors.getInt("protocolVersion"), BeamioConetChatProtocol.PROTOCOL_VERSION)
        assertEquals(android.getInt("protocolVersion"), result.getInt("protocolVersion"))
        assertEquals(android.getInt("minProtocolVersion"), result.getInt("minProtocolVersion"))
        assertEquals("android", result.getString("implementation"))
        // The shared vector's Android list is the production declaration (spec 25.52Y.119, 25.52Y.121): 15 names, ending with identity.kpresent.v1
        // and identity.native-keys.v1. wallet.credential.v1 (spec 25.37.4 第 1 项, 25.52Y.44) is not in the spec copy below; every build declares it
        // from the capability list, so it is added here unconditionally (restored 2026-12-06).
        // identity.first.status.v1 (0.2.34, decision of 2026-12-02) is declared by every build. The shared vector is a copy of the spec and does not list it
        // yet (the copy is never edited here): it is appended, as native-keys was before the vector had it, until the spec and the copy are updated.
        // r10b (coordinator c): the spec copy is not edited and does not list the two chat-daemon names below; every build declares them,
        // so they are inserted into the vector list right after send.mailboxWrap, where CAPABILITIES declares them.
        val vectorNames = strings(android.getJSONArray("capabilities")).toMutableList()
        // chat.fileUpload.v1 (SDK 0.2.53 onward) is declared by every build next to chat.imageUpload.v1 and is not in the spec copy either.
        vectorNames.addAll(vectorNames.indexOf("send.mailboxWrap") + 1, listOf(MailboxProbe.CAPABILITY, ChatImageUpload.CAPABILITY, ChatImageUpload.FILE_CAPABILITY, ChatImageUpload.VOICE_CAPABILITY))
        val expected = vectorNames + listOf(network.conet.chat.nativekey.FirstIdentityEvents.CAPABILITY, BeamioConetChatProtocol.VOICE_CALL_V4_CAPABILITY) +
            listOf("wallet.credential.v1")
        assertEquals(expected, strings(result.getJSONArray("capabilities")))
        assertFalse(
            "shell.chat.local-first.v1 must not be declared (D78 J229)",
            BeamioConetChatProtocol.CAPABILITIES.contains("shell.chat.local-first.v1"),
        )
        for (cap in BeamioConetChatProtocol.CAPABILITIES) {
            // The only name outside the spec copy's top-level union is wallet.credential.v1 (declared by every build, not in the spec copy).
            if (cap == BeamioConetChatProtocol.WALLET_CREDENTIAL_CAPABILITY) continue
            if (cap == network.conet.chat.nativekey.FirstIdentityEvents.CAPABILITY) continue
            if (cap == BeamioConetChatProtocol.VOICE_CALL_V4_CAPABILITY) continue
            // r10b (coordinator c): not in the spec copy; declared by every build.
            if (cap == MailboxProbe.CAPABILITY || cap == ChatImageUpload.CAPABILITY || cap == ChatImageUpload.FILE_CAPABILITY || cap == ChatImageUpload.VOICE_CAPABILITY) continue
            assertTrue("$cap is not a spec capability", cap in all)
        }
        // spec 25.52Y.45: hello.sdkVersion is this build's artifact version, not a vector literal. A suffixed artifact (the QA suffix property was removed in strip-qa B2)
        // has VERSION_NAME with the suffix while SDK_VERSION stays the formal 0.2.24 (known): the equality is asserted for the
        // formal version only. The diagnostic artifact is identified by its AAR sha256 and the logcat line, not by hello.sdkVersion.
        if (!BuildConfig.VERSION_NAME.contains("-")) {
            assertEquals(BuildConfig.VERSION_NAME, result.getString("sdkVersion"))
            assertEquals(BuildConfig.VERSION_NAME, BeamioConetChatProtocol.SDK_VERSION)
        }
    }

    @Test
    fun callSignalClassification() {
        val cases = vectors.getJSONArray("callSignal")
        assertTrue(cases.length() > 0)
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val name = c.getString("name")
            val line = c.getString("line")
            val got = BeamioConetChatCallSignal.classify(line)
            val expect = c.optJSONObject("expect")
            if (expect == null) {
                assertNull(name, got)
                continue
            }
            assertNotNull(name, got)
            assertEquals(name, expect.getString("kind"), got!!.kind)
            assertEquals(name, expect.getString("type"), got.type)
            assertEquals(name, expect.getString("callId"), got.callId)
            assertEquals(name, expect.getString("sessionId"), got.sessionId)
            assertEquals(name, if (expect.has("rejectReason")) expect.getString("rejectReason") else null, got.rejectReason)
        }
    }

    @Test
    fun wireBuilders() {
        val cases = vectors.getJSONArray("builders")
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val name = c.getString("name")
            val inp = c.getJSONObject("input")
            val built = when (name) {
                "deliveryAckCommand" ->
                    BeamioConetChatWire.deliveryAckCommand(inp.getString("eoa"), inp.getString("armorHash"), inp.getLong("timestamp"))
                "deliveryReceipt" ->
                    BeamioConetChatWire.deliveryReceipt(inp.getString("sendId"), inp.getString("armorHash"), inp.getLong("deliveredAt"), inp.getString("eoa"))
                "pendingRow" ->
                    BeamioConetChatWire.pendingRow(inp.getString("sendId"), inp.getString("text"), inp.getLong("createdAt"))
                "chatEnvelope" ->
                    BeamioConetChatWire.chatEnvelope(inp.getLong("timestamp"), inp.getString("text"), inp.getString("from"), inp.getString("signMessage"))
                "mailboxWork", "mailboxWorkPush" ->
                    BeamioConetChatWire.mailboxWork(inp.getString("data"), inp.getBoolean("noPush"))
                else -> {
                    fail("no Android builder for $name")
                    continue
                }
            }
            assertTrue("$name: $built", jsonEquals(built, c.getJSONObject("expect")))
        }
    }

    @Test
    fun ackHashes() {
        val cases = vectors.getJSONArray("ackHash")
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            assertEquals(c.getString("name"), c.getString("armorHash"), ConetChatCryptoUtil.keccakUtf8Hex(c.getString("armor")))
        }
        val envelopes = vectors.getJSONArray("envelopes")
        for (i in 0 until envelopes.length()) {
            val e = envelopes.getJSONObject(i)
            assertEquals(e.getString("name"), e.getString("armorHash"), ConetChatCryptoUtil.keccakUtf8Hex(e.getString("armor")))
        }
    }
}

/** Structural JSON equality (Android's org.json has no `similar`). Numbers compare by value. */
private fun jsonEquals(a: Any?, b: Any?): Boolean = when {
    a is org.json.JSONObject && b is org.json.JSONObject -> {
        val ka = a.keys().asSequence().toSet()
        val kb = b.keys().asSequence().toSet()
        ka == kb && ka.all { jsonEquals(a.opt(it), b.opt(it)) }
    }
    a is org.json.JSONArray && b is org.json.JSONArray ->
        a.length() == b.length() && (0 until a.length()).all { jsonEquals(a.opt(it), b.opt(it)) }
    a is Number && b is Number -> a.toDouble() == b.toDouble() && a.toLong() == b.toLong()
    else -> a == b
}
