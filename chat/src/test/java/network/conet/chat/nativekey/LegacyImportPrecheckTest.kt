package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import network.conet.chat.nativekey.PgpMigrationKeys.ACCOUNT as ACC
import network.conet.chat.nativekey.PgpMigrationKeys.OTHER as OTH
import network.conet.chat.nativekey.PgpMigrationKeys.WORKSPACE as WS

/**
 * J1070 D-1: the three proofs of an adoption (pair, owner, chain) are decided before any write. A refusal of any one of them writes nothing: no N,
 * no M and no last code, and the legacy key stays where it is. The control case passes all three. Each refusal has its own case, so removing one
 * check turns exactly its case red. D-4: the pgpMigrate command reads no legacy source.
 */
class LegacyImportPrecheckTest {
    private val a = PgpMigrationKeys.a
    private val b = PgpMigrationKeys.b

    private fun assertNothingWritten(files: NativeTestFiles) {
        assertTrue("nothing written: no N, no M, no last code", files.map.isEmpty())
    }

    /** Control: all three proofs pass, so the legacy key is migrated: N, M and the last code are written. */
    @Test
    fun allThreeProofsMigrateTheLegacyKey() {
        val wrap = NativeTestWrap()
        val files = NativeTestFiles()
        val result = migrationEngine(files, wrap, legacyRecord(ACC, a.priv, a.pub), ChainAnswer.Found(a.fp)).run()
        assertEquals(MigrationCode.OK, result.code)
        assertTrue(files.read(stagedFileName()) != null)
        assertTrue(files.read(markerFileName()) != null)
        assertTrue(files.read(lastCodeFileName()) != null)
    }

    /**
     * Proof 1 (pair): a public key that does not pair with the private key is refused before any write. The chain answers with the public key's own
     * fingerprint, so the pair is the only proof that fails here (the chain would otherwise refuse too).
     */
    @Test
    fun aPairRefusalWritesNothing() {
        val wrap = NativeTestWrap()
        val files = NativeTestFiles()
        val result = migrationEngine(files, wrap, legacyRecord(ACC, a.priv, b.pub), ChainAnswer.Found(b.fp)).run()
        assertEquals(MigrationCode.FINGERPRINT_MISMATCH, result.code)
        assertNull(files.read(stagedFileName()))
        assertNull(files.read(markerFileName()))
        assertNull(files.read(lastCodeFileName()))
        assertNothingWritten(files)
    }

    /** Proof 2 (owner): a label that is not the account of this run is refused before any write, although the pair and the chain match. */
    @Test
    fun anOwnerRefusalWritesNothing() {
        val wrap = NativeTestWrap()
        val files = NativeTestFiles()
        val result = migrationEngine(files, wrap, legacyRecord(OTH, a.priv, a.pub), ChainAnswer.Found(a.fp)).run()
        assertEquals(MigrationCode.ACCOUNT_MISMATCH, result.code)
        assertNothingWritten(files)
    }

    /** Proof 3 (chain): a registration with another key, or no registration, is refused before any write. */
    @Test
    fun aChainRefusalWritesNothing() {
        val wrap = NativeTestWrap()
        val other = NativeTestFiles()
        assertEquals(
            MigrationCode.FINGERPRINT_MISMATCH,
            migrationEngine(other, wrap, legacyRecord(ACC, a.priv, a.pub), ChainAnswer.Found(b.fp)).run().code,
        )
        assertNothingWritten(other)

        val absent = NativeTestFiles()
        assertEquals(
            MigrationCode.FINGERPRINT_MISMATCH,
            migrationEngine(absent, wrap, legacyRecord(ACC, a.priv, a.pub), ChainAnswer.Absent).run().code,
        )
        assertNothingWritten(absent)
    }

    /**
     * With the approval gate closed (the production build) the run still answers `verify_unavailable` before any proof is decided, and writes no N
     * and no M. The shared vectors M-26 and M-27 fix this order.
     */
    @Test
    fun withTheGateClosedTheRunAnswersVerifyUnavailableAndWritesNoStagedOrMarkerRecord() {
        val wrap = NativeTestWrap()
        val files = NativeTestFiles()
        val faults = MigrationFaults(approved = false)
        val result = migrationEngine(files, wrap, legacyRecord(ACC, a.priv, a.pub), ChainAnswer.Found(a.fp), faults).run()
        assertEquals(MigrationCode.VERIFY_UNAVAILABLE, result.code)
        assertNull(files.read(stagedFileName()))
        assertNull(files.read(markerFileName()))
    }

    /**
     * D-4: the pgpMigrate command reads no legacy source. A legacy key that exists is not read, so nothing is staged or adopted; the answer is the
     * existing `none` code.
     */
    @Test
    fun theCommandWithoutLegacySourceReadsNoLegacyKey() {
        val wrap = NativeTestWrap()
        val files = NativeTestFiles()
        val engine = PgpMigrationEngine(
            eoa = ACC,
            legacy = NoLegacySource,
            primary = null,
            staged = SealedStagedStore(wrap, files, ACC, WS),
            marker = SealedMarkerStore(wrap, files, ACC, WS),
            lastCode = FileLastCodeStore(files, ACC, WS),
            chain = FixedChain(ChainAnswer.Found(a.fp)),
            crypto = NativeMigrationCrypto(approvedFlag = true),
            recovery = FixedRecovery(p = false, chain = false),
            lock = FixedLock(busy = false),
        )
        assertEquals(MigrationCode.NONE, engine.run().code)
        assertNull(files.read(stagedFileName()))
        assertNull(files.read(markerFileName()))
    }
}
