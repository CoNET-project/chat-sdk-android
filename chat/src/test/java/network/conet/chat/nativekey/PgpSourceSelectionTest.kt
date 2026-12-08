package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import network.conet.chat.nativekey.PgpMigrationKeys.ACCOUNT as ACC
import network.conet.chat.nativekey.PgpMigrationKeys.OTHER as OTH

/**
 * The source selection of an adoption run when the page store's record P is present (selectLegacy). P has priority over L. L is only read:
 * it is compared with P by public fingerprint and is never the source of an import.
 *  - a fingerprint disagreement refuses before any N or M is written, and nothing is imported in its place; it seals and removes no key,
 *    renames and deletes no vault file, removes no page copy, and records exactly `fingerprint_mismatch` as the last code;
 *  - with P and L holding one key, the import is P's record (its owner is this account), not L's;
 *  - a failed read of L, answered as no record (the production reader raises no error), leaves the P path's result unchanged;
 *  - a read of L that throws writes nothing.
 * Restoring L as the source (`return l ?: p` in selectLegacy) turns [aPrimaryRecordIsTheSourceNotTheLegacyRecord] red.
 */
class PgpSourceSelectionTest {
    private val a = PgpMigrationKeys.a
    private val b = PgpMigrationKeys.b

    /** A legacy source that fails its read with an exception. */
    private class ThrowingLegacy : MigrationLegacy {
        override fun read(): LegacyRecord? = throw IOException("injected read failure of L")
    }

    /** A vault file view that lists every write, rename and delete by name. Reads pass through unchanged. */
    private class CountingFiles(private val inner: VaultFiles) : VaultFiles {
        val writes = ArrayList<String>()
        val renames = ArrayList<String>()
        val deletes = ArrayList<String>()

        override fun read(name: String): ByteArray? = inner.read(name)

        override fun write(name: String, bytes: ByteArray) {
            writes += name
            inner.write(name, bytes)
        }

        override fun delete(name: String) {
            deletes += name
            inner.delete(name)
        }

        override fun rename(from: String, to: String) {
            renames += to
            inner.rename(from, to)
        }

        override fun exists(name: String): Boolean = inner.exists(name)

        override fun names(): List<String> = inner.names()
    }

    /** A key wrap view that counts every seal (key material sealed into the vault) and every key removal. */
    private class CountingWrap(private val inner: KeyWrap) : KeyWrap {
        var seals = 0
        var keyRemovals = 0

        override fun seal(aad: ByteArray, plain: ByteArray): ByteArray {
            seals++
            return inner.seal(aad, plain)
        }

        override fun open(aad: ByteArray, sealed: ByteArray): ByteArray? = inner.open(aad, sealed)

        override fun deleteKey(): Boolean {
            keyRemovals++
            return inner.deleteKey()
        }

        override fun keyPresent(): Boolean? = inner.keyPresent()

        override fun presence(): WrapKeyPresence = inner.presence()
    }

    /** P and L hold the same key, and L names another owner. The import is P's record, whose owner is this account. */
    @Test
    fun aPrimaryRecordIsTheSourceNotTheLegacyRecord() {
        val wrap = NativeTestWrap()
        val files = NativeTestFiles()
        val result = migrationEngine(
            files,
            wrap,
            legacy = legacyRecord(OTH, a.priv, a.pub),
            chain = ChainAnswer.Found(a.fp),
            primary = legacyRecord(ACC, a.priv, a.pub),
        ).run()
        assertEquals(MigrationCode.OK, result.code)
        assertTrue("P is imported and staged", files.read(stagedFileName()) != null)
    }

    /** P and L disagree on the public fingerprint: refused before any N or M is written, and L is not imported in P's place. */
    @Test
    fun aFingerprintDisagreementRefusesWithoutWritingOrImporting() {
        val wrap = NativeTestWrap()
        val files = NativeTestFiles()
        val result = migrationEngine(
            files,
            wrap,
            legacy = legacyRecord(ACC, b.priv, b.pub),
            chain = ChainAnswer.Found(a.fp),
            primary = legacyRecord(ACC, a.priv, a.pub),
        ).run()
        assertEquals(MigrationCode.FINGERPRINT_MISMATCH, result.code)
        assertNull("no N is written", files.read(stagedFileName()))
        assertNull("no M is written", files.read(markerFileName()))
    }

    /**
     * P and L disagree on the public fingerprint: the run seals no key, removes none, renames and deletes no vault file, and removes no page
     * copy. The only vault write is the last-code record.
     */
    @Test
    fun aFingerprintDisagreementWritesNoKeyOrVaultRecord() {
        val files = CountingFiles(NativeTestFiles())
        val wrap = CountingWrap(NativeTestWrap())
        val wallet = FixedWallet(present = true)
        val result = migrationEngine(
            files,
            wrap,
            legacy = legacyRecord(ACC, b.priv, b.pub),
            chain = ChainAnswer.Found(a.fp),
            primary = legacyRecord(ACC, a.priv, a.pub),
            wallet = wallet,
        ).run()
        assertEquals(MigrationCode.FINGERPRINT_MISMATCH, result.code)
        assertEquals("no key is sealed into the vault", 0, wrap.seals)
        assertEquals("no key is removed", 0, wrap.keyRemovals)
        assertEquals("the only vault write is the last-code record", listOf(lastCodeFileName()), files.writes)
        assertEquals("no vault file is renamed", emptyList<String>(), files.renames)
        assertEquals("no vault file is deleted", emptyList<String>(), files.deletes)
        assertEquals("the page copy is not removed", 0, wallet.removeCalls)
    }

    /** P and L disagree on the public fingerprint: the recorded last code is exactly `fingerprint_mismatch`, compared as a whole string. */
    @Test
    fun aFingerprintDisagreementRecordsExactlyTheMismatchCode() {
        val files = NativeTestFiles()
        val result = migrationEngine(
            files,
            NativeTestWrap(),
            legacy = legacyRecord(ACC, b.priv, b.pub),
            chain = ChainAnswer.Found(a.fp),
            primary = legacyRecord(ACC, a.priv, a.pub),
        ).run()
        assertEquals(MigrationCode.FINGERPRINT_MISMATCH, result.code)
        assertEquals(
            "the last code is exactly fingerprint_mismatch",
            "fingerprint_mismatch",
            FileLastCodeStore(files, ACC, PgpMigrationKeys.WORKSPACE).read(),
        )
    }

    /**
     * A failed read of L is answered as no record, as the production reader does (BeamioChatPgpStore.legacyCopy returns null and raises
     * no error). The P path then gives the result it gives with L absent.
     */
    @Test
    fun aFailedReadOfLeavesThePrimaryPathUnchanged() {
        val failedFiles = NativeTestFiles()
        val failedRun = migrationEngine(
            failedFiles,
            NativeTestWrap(),
            legacy = null,
            chain = ChainAnswer.Found(a.fp),
            primary = legacyRecord(ACC, a.priv, a.pub),
        ).run()
        assertEquals(MigrationCode.OK, failedRun.code)
        assertTrue("P is staged", failedFiles.read(stagedFileName()) != null)
        assertTrue("P is marked", failedFiles.read(markerFileName()) != null)
    }

    /** A read of L that throws stops the run before any write: no N, no M, no marker of any kind. */
    @Test
    fun aThrowingReadOfLWritesNothing() {
        val wrap = NativeTestWrap()
        val files = NativeTestFiles()
        val engine = PgpMigrationEngine(
            eoa = ACC,
            legacy = ThrowingLegacy(),
            primary = legacyRecord(ACC, a.priv, a.pub),
            staged = SealedStagedStore(wrap, files, ACC, PgpMigrationKeys.WORKSPACE),
            marker = SealedMarkerStore(wrap, files, ACC, PgpMigrationKeys.WORKSPACE),
            lastCode = FileLastCodeStore(files, ACC, PgpMigrationKeys.WORKSPACE),
            chain = FixedChain(ChainAnswer.Found(a.fp)),
            crypto = NativeMigrationCrypto(approvedFlag = true),
            recovery = FixedRecovery(p = false, chain = false),
            lock = FixedLock(busy = false),
        )
        var thrown: IOException? = null
        try {
            engine.run()
        } catch (e: IOException) {
            thrown = e
        }
        assertTrue("the read failure is raised, not answered", thrown != null)
        assertNull("no N is written", files.read(stagedFileName()))
        assertNull("no M is written", files.read(markerFileName()))
    }
}
