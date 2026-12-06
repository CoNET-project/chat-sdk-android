package network.conet.chat.nativekey

import java.io.IOException
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * A phrase record that names no canonical account (no `eoa` field, or one that is not a canonical address) and reads as unreadable is no
 * phrase, so the vault is Ready for its key record with keyOnly set (computeState, observedNoPhrase). A canonical account whose phrase
 * cannot be opened stays unknown: Locked(unreadable), keyOnly false. So does a transient read failure of the wrapping key.
 */
class NativePhraseEoaFieldTest {
    private val phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    private fun key() = checkNotNull(MnemonicDerivation.deriveKey(phrase))
    private fun eoa(): String = checkNotNull(WalletAddress.fromPrivateKey(key())).lowercase()

    private fun imported(files: NativeTestFiles, wrap: NativeTestWrap) {
        assertEquals(NativeWalletVault.Import.OK, NativeWalletVault(wrap, files).importMnemonicKey(eoa(), key(), phrase))
    }

    /** Replaces the phrase record. With [markerConsistent] the marker is recomputed over the new bytes (a corruption the marker check cannot see). */
    private fun replacePhrase(files: NativeTestFiles, bytes: ByteArray, markerConsistent: Boolean) {
        files.map[NativeWalletVault.MNEM] = bytes
        if (markerConsistent) files.map[NativeWalletVault.MARK] = NativeWalletVault.markerOf(files.map[NativeWalletVault.REC]!!, bytes)
    }

    private fun stateAndKeyOnly(files: NativeTestFiles, wrap: NativeTestWrap): Pair<NativeWalletVault.State, Boolean> {
        val vault = NativeWalletVault(wrap, files)
        val state = vault.state()
        return state to (vault.snapshotWithKeyOnly()?.keyOnly ?: false)
    }

    private fun assertReadyKeyOnly(id: String, files: NativeTestFiles, wrap: NativeTestWrap) {
        val (state, keyOnly) = stateAndKeyOnly(files, wrap)
        assertTrue("$id: expected Ready, got $state", state is NativeWalletVault.State.Ready)
        assertEquals("$id: the account of the key record", eoa(), (state as NativeWalletVault.State.Ready).eoa.lowercase())
        assertTrue("$id: keyOnly", keyOnly)
    }

    private fun assertLockedUnreadable(id: String, files: NativeTestFiles, wrap: NativeTestWrap) {
        val (state, keyOnly) = stateAndKeyOnly(files, wrap)
        assertTrue("$id: expected Locked(unreadable), got $state", state is NativeWalletVault.State.Locked && state.reason == "unreadable")
        assertFalse("$id: not keyOnly", keyOnly)
    }

    // ---- the case of the report: no canonical EOA field, marker consistent ----

    @Test
    fun a3MnemWithoutEoaFieldMarkerConsistentIsReadyKeyOnly() {
        val files = NativeTestFiles(); val wrap = NativeTestWrap(); imported(files, wrap)
        replacePhrase(files, """{"note":"corrupt"}""".toByteArray(Charsets.UTF_8), markerConsistent = true)
        assertReadyKeyOnly("A3", files, wrap)
    }

    @Test
    fun a2MnemNotJsonMarkerConsistentIsReadyKeyOnly() {
        val files = NativeTestFiles(); val wrap = NativeTestWrap(); imported(files, wrap)
        replacePhrase(files, "not json".toByteArray(Charsets.UTF_8), markerConsistent = true)
        assertReadyKeyOnly("A2", files, wrap)
    }

    /** Other non-canonical envelopes behave like A3: each names no canonical account, so no phrase is held. */
    @Test
    fun nonCanonicalEoaVariantsAreReadyKeyOnly() {
        val upper = "0x" + eoa().removePrefix("0x").uppercase()
        val variants = linkedMapOf(
            "empty eoa" to JSONObject().put("eoa", "").put("ct", "AAAA").toString().toByteArray(Charsets.UTF_8),
            "upper-case address" to JSONObject().put("eoa", upper).put("ct", "AAAA").toString().toByteArray(Charsets.UTF_8),
            "short address" to JSONObject().put("eoa", "0x1234").put("ct", "AAAA").toString().toByteArray(Charsets.UTF_8),
            "non-string eoa" to JSONObject().put("eoa", 1).put("ct", "AAAA").toString().toByteArray(Charsets.UTF_8),
            "empty object" to "{}".toByteArray(Charsets.UTF_8),
            "empty bytes" to ByteArray(0),
        )
        for ((id, bytes) in variants) {
            val files = NativeTestFiles(); val wrap = NativeTestWrap(); imported(files, wrap)
            replacePhrase(files, bytes, markerConsistent = true)
            assertReadyKeyOnly(id, files, wrap)
        }
    }

    // ---- controls: the rules that must not change ----

    @Test
    fun controlB0ValidPhraseIsReadyNotKeyOnly() {
        val files = NativeTestFiles(); val wrap = NativeTestWrap(); imported(files, wrap)
        val (state, keyOnly) = stateAndKeyOnly(files, wrap)
        assertTrue("B0: $state", state is NativeWalletVault.State.Ready)
        assertFalse("B0 keyOnly", keyOnly)
    }

    @Test
    fun controlEEnvelopeCanonicalEoaUndecryptableMarkerConsistentIsLockedUnreadable() {
        val files = NativeTestFiles(); val wrap = NativeTestWrap(); imported(files, wrap)
        replacePhrase(files, JSONObject().put("eoa", eoa()).put("ct", "AAAA").toString().toByteArray(Charsets.UTF_8), markerConsistent = true)
        assertLockedUnreadable("E", files, wrap)
    }

    @Test
    fun controlFEnvelopeCanonicalOtherEoaMarkerConsistentIsLockedUnreadable() {
        val files = NativeTestFiles(); val wrap = NativeTestWrap(); imported(files, wrap)
        val other = "0x" + "22".repeat(20)
        replacePhrase(files, JSONObject().put("eoa", other).put("ct", "AAAA").toString().toByteArray(Charsets.UTF_8), markerConsistent = true)
        assertLockedUnreadable("F", files, wrap)
    }

    @Test
    fun controlAMarkerNotRecomputedIsLockedMarkerMismatch() {
        val files = NativeTestFiles(); val wrap = NativeTestWrap(); imported(files, wrap)
        replacePhrase(files, """{"note":"corrupt"}""".toByteArray(Charsets.UTF_8), markerConsistent = false)
        val (state, keyOnly) = stateAndKeyOnly(files, wrap)
        assertTrue("A: $state", state is NativeWalletVault.State.Locked && state.reason == "marker_mismatch")
        assertFalse("A keyOnly", keyOnly)
    }

    /** A canonical record whose wrapping key fails transiently is not a missing phrase: it stays unknown (Locked unreadable, bytes kept). */
    @Test
    fun negativeTransientWrapFailureWithCanonicalEoaIsNotCountedAsNoPhrase() {
        val files = NativeTestFiles(); val wrap = NativeTestWrap(); imported(files, wrap)
        wrap.openOverride = { throw IOException("keystore busy") }
        assertLockedUnreadable("transient wrap failure", files, wrap)
        assertTrue("the phrase record is kept", files.map.containsKey(NativeWalletVault.MNEM))
    }

    // ---- the normal write path writes the canonical account ----

    @Test
    fun importWritesACanonicalEoaFieldIntoThePhraseRecord() {
        val files = NativeTestFiles(); val wrap = NativeTestWrap(); imported(files, wrap)
        val written = JSONObject(String(files.map[NativeWalletVault.MNEM]!!, Charsets.UTF_8))
        assertTrue(NativeWalletVault.isCanonicalEoa(written.getString("eoa")))
        assertEquals(eoa(), written.getString("eoa").lowercase())
    }
}
