package network.conet.chat

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

/**
 * Verifies that the bundled voice-v4 specification export matches its 32-file SHA256SUMS manifest
 * and carries the r7 relay-armor, pay-free accept canonical, listen-pay, and infrastructure table vectors.
 */
class VoiceV4R7ExportTest {
    private val loader = requireNotNull(javaClass.classLoader)

    private fun readResourceBytes(relPath: String): ByteArray =
        requireNotNull(loader.getResourceAsStream("voice-v4/$relPath")) {
            "missing voice-v4 resource: $relPath"
        }.use { it.readBytes() }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    @Test
    fun allManifestEntriesMatchSha256SumsByteForByte() {
        val manifestLines = String(readResourceBytes("SHA256SUMS"), Charsets.UTF_8)
            .lines()
            .filter { it.isNotBlank() }
        assertEquals(32, manifestLines.size)
        for (line in manifestLines) {
            val parts = line.trim().split(Regex("\\s+"), limit = 2)
            assertEquals("bad manifest line: $line", 2, parts.size)
            val expectedHex = parts[0]
            val relPath = parts[1]
            val actualHex = sha256Hex(readResourceBytes(relPath))
            assertEquals("sha256 mismatch for $relPath", expectedHex, actualHex)
        }
    }

    @Test
    fun r7RelayPayAndInfraFixturesArePresent() {
        val canonical = JSONObject(String(readResourceBytes("vectors/crypto/canonical.json"), Charsets.UTF_8))
        val accept = canonical.getJSONObject("accept")
        assertFalse(accept.has("payDigest"))
        assertFalse(accept.getString("canonical").contains("payDigest:"))
        assertEquals(9, accept.getString("canonical").lines().size)
        assertTrue(canonical.has("relayArmorSha256"))

        val relayFixtures = JSONObject(String(readResourceBytes("fixtures/test-only-relay-pgp.json"), Charsets.UTF_8))
        assertEquals(4, relayFixtures.getJSONArray("keys").length())
        assertEquals(2, relayFixtures.getJSONArray("mailbox").length())

        val infra = JSONObject(String(readResourceBytes("vectors/wire/infra-node-table.json"), Charsets.UTF_8))
        assertEquals(6, infra.getJSONArray("rows").length())
        assertNotNull(infra.getJSONArray("checks"))
        val encodedKeyDecode = infra.getJSONObject("encodedKeyDecode")
        assertEquals(5, encodedKeyDecode.getJSONArray("cases").length())
        assertEquals(
            "BB64E2DB230F4EA3",
            encodedKeyDecode.getJSONObject("live").getString("domain"),
        )
        assertNotNull(readResourceBytes("fixtures/live-bb64e2db230f4ea3-encoded-key.json"))

        val listenPay = JSONObject(String(readResourceBytes("vectors/wire/listen-pay.json"), Charsets.UTF_8))
        assertTrue(listenPay.has("longCallRelisten"))
    }
}
