package network.conet.chat

import network.conet.chat.BeamioChatPgpStore.SiNode
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.Base64

/**
 * Encoded-key decode cases from vectors/wire/infra-node-table.json,
 * driven by the live guardian-node fixture and the shared decode rule.
 */
class BeamioGuardianEncodedKeyDecodeTest {
    private val loader = requireNotNull(javaClass.classLoader)

    private fun resource(rel: String): ByteArray =
        requireNotNull(loader.getResourceAsStream("voice-v4/$rel")) {
            "missing voice-v4 resource: $rel"
        }.use { it.readBytes() }

    private fun sha256Hex(text: String): String =
        MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    private val live by lazy {
        JSONObject(String(resource("fixtures/live-bb64e2db230f4ea3-encoded-key.json"), Charsets.UTF_8))
    }

    private val cases by lazy {
        JSONObject(String(resource("vectors/wire/infra-node-table.json"), Charsets.UTF_8))
            .getJSONObject("encodedKeyDecode")
            .getJSONArray("cases")
    }

    private fun case(id: String): JSONObject {
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            if (c.getString("id") == id) return c
        }
        error("missing encodedKeyDecode case $id")
    }

    private fun liveEncodedKey(): String = live.getString("encodedKey")

    private fun cleanBase64(): String {
        val raw = liveEncodedKey()
        assertEquals(1, raw.length % 4)
        return raw.dropLast(1)
    }

    private fun whitespaceWrapped(): String {
        val clean = cleanBase64()
        return clean.chunked(64).joinToString("\n") + "\n"
    }

    private fun illegalMidChar(): String {
        val raw = liveEncodedKey()
        return raw.substring(0, 432) + "*" + raw.substring(432)
    }

    private fun urlSafeInjected(): String {
        val chars = cleanBase64().toCharArray()
        chars[8] = '-'
        chars[9] = '_'
        return String(chars)
    }

    @Test
    fun encodedKeyLiveBb64DropLastAcceptsRow() {
        val c = case("encoded-key-live-bb64-drop-last")
        val raw = liveEncodedKey()
        assertEquals(c.getJSONObject("input").getString("encodedKeySha256"), sha256Hex(raw))
        assertEquals(865, raw.length)
        assertEquals(1, raw.length % 4)

        val armor = BeamioGuardianNodeWatch.decodeEncodedKey(raw)
        assertNotNull(armor)
        assertEquals(648, armor!!.toByteArray(Charsets.UTF_8).size)
        assertEquals("BB64E2DB230F4EA3", BeamioGuardianNodeWatch.keyIdOfArmor(armor))
        assertTrue(
            BeamioGuardianNodeWatch.rowQualified(
                SiNode("203.0.113.118", "BB64E2DB230F4EA3", "PA.US", armor),
            ),
        )
    }

    @Test
    fun encodedKeyIllegalMidCharRejectsOnlyThatRow() {
        val c = case("encoded-key-illegal-mid-char")
        val bad = illegalMidChar()
        assertEquals(c.getJSONObject("input").getString("encodedKeySha256"), sha256Hex(bad))
        assertNull(BeamioGuardianNodeWatch.decodeEncodedKey(bad))
    }

    @Test
    fun encodedKeyTableKeepsValidRowWhenPeerIsIllegal() {
        case("encoded-key-table-keeps-valid-row")
        val goodPgp = liveEncodedKey()
        val badPgp = illegalMidChar()
        assertNotNull(BeamioGuardianNodeWatch.decodeEncodedKey(goodPgp))
        assertNull(BeamioGuardianNodeWatch.decodeEncodedKey(badPgp))

        val page = page(
            listOf(
                RawRow(goodPgp, "BB64E2DB230F4EA3", "203.0.113.118"),
                RawRow(badPgp, "BB64E2DB230F4EA3", "203.0.113.119"),
            ),
        )
        val decoded = BeamioGuardianNodeWatch.decode(page)
        assertNotNull(decoded)
        assertEquals(1, decoded!!.nodes.size)
        assertEquals("BB64E2DB230F4EA3", decoded.nodes[0].domain.uppercase())
        assertEquals(2, decoded.raw)
    }

    @Test
    fun encodedKeyWhitespaceStrippedAccepts() {
        val c = case("encoded-key-whitespace-stripped")
        val wrapped = whitespaceWrapped()
        assertTrue(wrapped.any { it == '\n' })
        assertEquals(c.getJSONObject("input").getString("encodedKeySha256"), sha256Hex(wrapped))
        val armor = BeamioGuardianNodeWatch.decodeEncodedKey(wrapped)
        assertNotNull(armor)
        assertEquals(648, armor!!.toByteArray(Charsets.UTF_8).size)
        assertEquals("BB64E2DB230F4EA3", BeamioGuardianNodeWatch.keyIdOfArmor(armor))
    }

    @Test
    fun encodedKeyUrlSafeRejected() {
        val c = case("encoded-key-url-safe-rejected")
        val urlSafe = urlSafeInjected()
        assertTrue(urlSafe.contains('-') && urlSafe.contains('_'))
        assertEquals(c.getJSONObject("input").getString("encodedKeySha256"), sha256Hex(urlSafe))
        assertNull(BeamioGuardianNodeWatch.decodeEncodedKey(urlSafe))
    }

    @Test
    fun mimeDecoderAloneStillRejectsLiveMod4RemainderOne() {
        // Documents the pre-fix failure mode: strict MIME/RFC decode without rule ② drops BB64.
        val raw = liveEncodedKey()
        var threw = false
        try {
            Base64.getDecoder().decode(raw)
        } catch (_: IllegalArgumentException) {
            threw = true
        }
        assertTrue(threw)
        assertFalse(threw && BeamioGuardianNodeWatch.decodeEncodedKey(raw) == null)
    }

    @Test
    fun encodedKeyRejectsWhenLengthModFourIsNotZeroAfterDrop() {
        // After stripping whitespace and the optional trailing char, length must be divisible by 4.
        assertNull(BeamioGuardianNodeWatch.decodeEncodedKey("ABC")) // len 3 → no drop → reject
        assertNull(BeamioGuardianNodeWatch.decodeEncodedKey("ABCDEFG")) // len 7 → no drop → reject
    }

    @Test
    fun encodedKeyAcceptsStandardTrailingPaddingEquals() {
        // Live BB64 body is a multiple of 3 bytes, so the clean form has no `=`.
        // A shorter payload that needs RFC4648 padding must still pass rule ⑤.
        val clean = cleanBase64()
        val full = Base64.getDecoder().decode(clean)
        val partial = full.copyOf(full.size - 1)
        val padded = Base64.getEncoder().encodeToString(partial)
        assertTrue("fixture must exercise trailing =", padded.endsWith("="))
        assertNotNull(BeamioGuardianNodeWatch.decodeEncodedKey(padded))
    }

    @Test
    fun encodedKeyRejectsExtraPaddingPastCanonicalBody() {
        // clean is already length % 4 == 0; appending "==" breaks rule ③ (length mod 4).
        assertNull(BeamioGuardianNodeWatch.decodeEncodedKey(cleanBase64() + "=="))
    }

    private data class RawRow(val pgp: String, val domain: String, val ip: String)

    private fun word(v: Long) = ByteArray(32).also { w -> for (i in 0 until 8) w[31 - i] = (v ushr (8 * i)).toByte() }

    private fun str(s: String): ByteArray {
        val b = s.toByteArray(Charsets.UTF_8)
        val out = ByteArray(32 + (b.size + 31) / 32 * 32)
        System.arraycopy(word(b.size.toLong()), 0, out, 0, 32)
        System.arraycopy(b, 0, out, 32, b.size)
        return out
    }

    private fun tuple(r: RawRow): ByteArray {
        val parts = listOf(r.pgp, r.domain, r.ip, "PA.US").map { str(it) }
        val out = ByteArrayOutputStream()
        out.write(word(118))
        var off = 32L * 5
        for (p in parts) {
            out.write(word(off))
            off += p.size
        }
        for (p in parts) out.write(p)
        return out.toByteArray()
    }

    private fun page(rows: List<RawRow>): ByteArray {
        val tuples = rows.map { tuple(it) }
        val out = ByteArrayOutputStream()
        out.write(word(32))
        out.write(word(rows.size.toLong()))
        var off = 32L * rows.size
        for (t in tuples) {
            out.write(word(off))
            off += t.size
        }
        for (t in tuples) out.write(t)
        return out.toByteArray()
    }
}
