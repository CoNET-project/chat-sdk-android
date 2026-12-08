package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

/**
 * R3 (2026-12-08, cold-start rule 10): a legacy PGP key is adopted only when all three proofs pass, and any mismatch is refused before any write.
 * Each proof has its own case, so removing one check turns exactly its case red. The control case shows the checks do not refuse everything.
 */
class LegacyAdoptionProofTest {
    private val random = SecureRandom()
    private val account = "0x" + "ab".repeat(20)
    private val otherAccount = "0x" + "cd".repeat(20)

    private fun refusal(v: LegacyAdoptionProof.Verdict): String? = (v as? LegacyAdoptionProof.Verdict.Refuse)?.reason

    /** Control: all three proofs pass, so the key is adopted. */
    @Test
    fun allThreeProofsAdoptTheLegacyKey() {
        val legacy = RecKeys.generate(account, random)
        val v = LegacyAdoptionProof.verify(legacy.privateArmor, legacy.publicArmor, account, account, legacy.identity.fingerprint)
        assertTrue("all three proofs pass: the key is adopted", v is LegacyAdoptionProof.Verdict.Adopt)
    }

    /** Proof 1 (keypair): a public key that does not pair with the private key is refused before any write. */
    @Test
    fun aKeypairMismatchIsRefusedBeforeAnyWrite() {
        val legacy = RecKeys.generate(account, random)
        val other = RecKeys.generate(account, random)
        val v = LegacyAdoptionProof.verify(legacy.privateArmor, other.publicArmor, account, account, legacy.identity.fingerprint)
        assertEquals("keypair_mismatch", refusal(v))
    }

    /** Proof 2 (owner label): a label that names another account is refused before any write, even when the pair and the chain match. */
    @Test
    fun anOwnerLabelNamingAnotherAccountIsRefusedBeforeAnyWrite() {
        val legacy = RecKeys.generate(account, random)
        val v = LegacyAdoptionProof.verify(legacy.privateArmor, legacy.publicArmor, otherAccount, account, legacy.identity.fingerprint)
        assertEquals("owner_mismatch", refusal(v))
    }

    /** Proof 3 (chain): a registration with another fingerprint, or no registration at all, is refused before any write. */
    @Test
    fun aChainFingerprintThatDiffersOrIsAbsentIsRefusedBeforeAnyWrite() {
        val legacy = RecKeys.generate(account, random)
        val other = RecKeys.generate(account, random)
        assertEquals(
            "chain_mismatch",
            refusal(LegacyAdoptionProof.verify(legacy.privateArmor, legacy.publicArmor, account, account, other.identity.fingerprint)),
        )
        assertEquals(
            "chain_mismatch",
            refusal(LegacyAdoptionProof.verify(legacy.privateArmor, legacy.publicArmor, account, account, null)),
        )
    }
}
