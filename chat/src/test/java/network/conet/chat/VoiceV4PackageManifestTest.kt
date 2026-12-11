package network.conet.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

class VoiceV4PackageManifestTest {
    private val loader = requireNotNull(javaClass.classLoader)

    private fun readResourceBytes(relPath: String): ByteArray =
        requireNotNull(loader.getResourceAsStream("voice-v4/$relPath")) {
            "missing voice-v4 resource: $relPath"
        }.use { it.readBytes() }

    private fun readManifest(relPath: String): List<Pair<String, String>> =
        String(readResourceBytes(relPath), Charsets.UTF_8)
            .lines()
            .filter { it.isNotBlank() }
            .map { line ->
                val parts = line.trim().split(Regex("\\s+"), limit = 2)
                assertEquals("bad manifest line", 2, parts.size)
                parts[0] to parts[1]
            }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun matchesSha256(expectedHex: String, bytes: ByteArray): Boolean =
        sha256Hex(bytes) == expectedHex

    @Test
    fun packageManifestEntriesMatchSharedVectorHashes() {
        val entries = readManifest("SHA256SUMS.package")
        assertEquals(3, entries.size)
        assertEquals(
            setOf(
                "vectors/wire/non-offer-admission-shared.json",
                "vectors/wire/inbound-pipeline-shared.json",
                "vectors/wire/offer-admission-shared.json",
            ),
            entries.map { it.second }.toSet(),
        )

        for ((expectedHex, relPath) in entries) {
            assertTrue(
                "sha256 mismatch for $relPath",
                matchesSha256(expectedHex, readResourceBytes(relPath)),
            )
        }
    }

    @Test
    fun packageManifestPathsAreSeparateFromFullManifest() {
        val fullPaths = readManifest("SHA256SUMS").map { it.second }.toSet()
        val packagePaths = readManifest("SHA256SUMS.package").map { it.second }.toSet()

        assertEquals(32, fullPaths.size)
        assertEquals(3, packagePaths.size)
        assertTrue(fullPaths.intersect(packagePaths).isEmpty())
        assertEquals(35, fullPaths.union(packagePaths).size)
    }

    @Test
    fun changedInMemoryVectorDoesNotMatchManifestHash() {
        val (expectedHex, relPath) = readManifest("SHA256SUMS.package")
            .single { it.second == "vectors/wire/offer-admission-shared.json" }
        val changedBytes = readResourceBytes(relPath).copyOf()
        changedBytes[0] = (changedBytes[0].toInt() xor 1).toByte()

        assertFalse(matchesSha256(expectedHex, changedBytes))
    }
}
