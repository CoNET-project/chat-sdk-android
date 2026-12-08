package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

/**
 * R3 (2026-12-08, cold-start rule 10): a legacy PGP key is adopted only when all three proofs pass, and any mismatch is refused before any write.
 * Each proof has its own case, so removing one check turns exactly its case red. The control case shows the checks do not refuse everything.
 * J1070 D-2: the owner proof is the gate account of the same run, not the label alone. The label only selects the candidate.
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
        val v = LegacyAdoptionProof.verify(legacy.privateArmor, legacy.publicArmor, account, account, account, legacy.identity.fingerprint)
        assertTrue("all three proofs pass: the key is adopted", v is LegacyAdoptionProof.Verdict.Adopt)
    }

    /** Proof 1 (keypair): a public key that does not pair with the private key is refused before any write. */
    @Test
    fun aKeypairMismatchIsRefusedBeforeAnyWrite() {
        val legacy = RecKeys.generate(account, random)
        val other = RecKeys.generate(account, random)
        val v = LegacyAdoptionProof.verify(legacy.privateArmor, other.publicArmor, account, account, account, legacy.identity.fingerprint)
        assertEquals("keypair_mismatch", refusal(v))
    }

    /** Proof 2 (owner): a label that names another account is refused before any write, even when the pair and the chain match. */
    @Test
    fun anOwnerLabelNamingAnotherAccountIsRefusedBeforeAnyWrite() {
        val legacy = RecKeys.generate(account, random)
        val v = LegacyAdoptionProof.verify(legacy.privateArmor, legacy.publicArmor, otherAccount, account, account, legacy.identity.fingerprint)
        assertEquals("owner_mismatch", refusal(v))
    }

    /**
     * J1070 D-2: a label that names this account is not proof on its own. The owner is the gate account of this run; when that account is another
     * one, the key is refused before any write, although the label, the pair and the chain all match.
     */
    @Test
    fun aLabelAloneIsNotProofWhenTheGateAccountIsAnother() {
        val legacy = RecKeys.generate(account, random)
        val v = LegacyAdoptionProof.verify(legacy.privateArmor, legacy.publicArmor, account, otherAccount, account, legacy.identity.fingerprint)
        assertEquals("gate_mismatch", refusal(v))
    }

    /**
     * No gate account readable now refuses for this run ("gate_unavailable"). It is not Unknown: no retry is scheduled, and the legacy key is left
     * untouched.
     */
    @Test
    fun noGateAccountNowRefusesForThisRunAndIsNeverUnknown() {
        val legacy = RecKeys.generate(account, random)
        val v = LegacyAdoptionProof.verify(legacy.privateArmor, legacy.publicArmor, account, null, account, legacy.identity.fingerprint)
        assertEquals("gate_unavailable", refusal(v))
        assertFalse("never a retry", v is LegacyAdoptionProof.Verdict.Unknown)
    }

    /** Proof 3 (chain): a registration with another fingerprint, or no registration at all, is refused before any write. */
    @Test
    fun aChainFingerprintThatDiffersOrIsAbsentIsRefusedBeforeAnyWrite() {
        val legacy = RecKeys.generate(account, random)
        val other = RecKeys.generate(account, random)
        assertEquals(
            "chain_mismatch",
            refusal(LegacyAdoptionProof.verify(legacy.privateArmor, legacy.publicArmor, account, account, account, other.identity.fingerprint)),
        )
        assertEquals(
            "chain_mismatch",
            refusal(LegacyAdoptionProof.verify(legacy.privateArmor, legacy.publicArmor, account, account, account, null)),
        )
    }
}
