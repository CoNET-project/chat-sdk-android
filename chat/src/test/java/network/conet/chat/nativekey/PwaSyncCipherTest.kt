package network.conet.chat.nativekey

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * The pwaWalletSync decision (SPEC-v2 §2, D116; Peter's ruling J389). Synthetic phrases and passcodes only.
 *
 * Each refusal is checked against the store it would have written to: nothing is stored, the current set does not move. A qualified phrase is stored
 * under the account it derives, whatever `eoa` or `seq` the request carries. A write failure is still an applied decision, so the SDK is initialised
 * in memory from the phrase (step 7).
 */
class PwaSyncCipherTest {

    @get:Rule
    val tmp = TemporaryFolder()

    /** The fixture of the account the rest of this file uses; its address is checked against the phrase in [theFixtureDerivesItsAccount]. */
    private val phraseA = "fog spot notable regret pizza coffee harvest ensure fog spot notable reflect"
    private val eoaA = "0xd49251e1e9f4d4d5bac808861fa4ce23053c986f"
    private val phraseB = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    private val passcode = "123456"

    private fun derivedOf(phrase: String): String {
        val key = checkNotNull(MnemonicDerivation.deriveKey(phrase)) { "fixture phrase does not derive a key" }
        return checkNotNull(WalletAddress.fromPrivateKey(key)).lowercase()
    }

    private fun storeIn(name: String = MnemonicSetStore.DIRECTORY): MnemonicSetStore =
        MnemonicSetStore(File(tmp.root, name))

    private fun setDir(): File = File(tmp.root, MnemonicSetStore.DIRECTORY)

    private fun setFiles(): List<String> = setDir().list()?.filter { it.startsWith("set.") }?.sorted() ?: emptyList()

    private fun plainBody(phrase: String, extra: Map<String, Any> = emptyMap()): JSONObject {
        val o = JSONObject().put("type", "pwaWalletSync").put("reqId", "r1").put("trustedOrigin", true).put("phrase", phrase)
        for ((k, v) in extra) o.put(k, v)
        return o
    }

    private fun cipherBody(cipher: JSONObject, pass: Any? = passcode): JSONObject {
        val o = JSONObject().put("type", "pwaWalletSync").put("reqId", "r2").put("trustedOrigin", true).put("cipher", cipher)
        if (pass != null) o.put("passcode", pass)
        return o
    }

    /** The v4 envelope of [phrase] under [pass] (the account is not in the envelope). */
    private fun v4(phrase: String, pass: String = passcode): JSONObject =
        MnemonicCipherV4.seal(pass, phrase, MnemonicCipherV3.newSalt(), MnemonicCipherV3.newIv())

    /** The v3 envelope of [phrase] for [eoa] under [pass], as the UI sends it. */
    private fun v3(eoa: String, phrase: String, pass: String = passcode): JSONObject {
        val env = MnemonicCipherV3.seal(eoa, pass, phrase, MnemonicCipherV3.newSalt(), MnemonicCipherV3.newIv())
        return JSONObject().put("v", env.v).put("mode", env.mode).put("eoa", env.eoa).put("kdf", env.kdf)
            .put("salt", env.saltB64).put("iv", env.ivB64).put("alg", env.alg).put("ct", env.ctB64)
    }

    private fun applied(d: PwaSyncCipher.Decision): PwaSyncCipher.Decision.Applied =
        (d as? PwaSyncCipher.Decision.Applied) ?: throw AssertionError("expected Applied, got $d")

    private fun refusedCode(d: PwaSyncCipher.Decision): String =
        (d as? PwaSyncCipher.Decision.Refused)?.code ?: throw AssertionError("expected Refused, got $d")

    /** Seeds the store with the plaintext set of [phraseA] as the current set (version 1). */
    private fun seeded(): MnemonicSetStore {
        val s = storeIn()
        assertTrue(applied(PwaSyncCipher.decide(s, plainBody(phraseA))).committed)
        return s
    }

    /** The current set as a comparable tuple; null when the store is not Found. */
    private fun currentKey(s: MnemonicSetStore): String? =
        (s.current() as? MnemonicSetStore.Current.Found)?.let { "${it.eoa}|${it.kind.tag}|${it.version}|${it.value}" }

    /** A1: a request `eoa` naming another account changes nothing: the phrase's account is stored. Mutation control: reading the request eoa turns this red. */
    @Test
    fun a1_aRequestEoaOfAnotherAccountDoesNotChangeTheAccount() {
        val s = storeIn()
        val other = "0x1111111111111111111111111111111111111111"
        val d = applied(PwaSyncCipher.decide(s, plainBody(phraseA, mapOf("eoa" to other))))
        assertTrue(d.committed)
        assertEquals(eoaA, d.eoa)
        assertEquals(listOf("set.$eoaA.plain.1.v1"), setFiles())
        assertEquals(eoaA, (s.current() as MnemonicSetStore.Current.Found).eoa)
    }

    /** A2: a phrase that is not BIP-39 is bad_request; the store and the current set do not change. */
    @Test
    fun a2_aPhraseThatIsNotBip39IsBadRequestAndWritesNothing() {
        val s = seeded()
        val before = currentKey(s)
        val files = setFiles()
        assertEquals("bad_request", refusedCode(PwaSyncCipher.decide(s, plainBody("not a phrase at all"))))
        assertEquals(before, currentKey(s))
        assertEquals(files, setFiles())
    }

    /**
     * A3: a cipher object that does not open is refused and writes nothing: no passcode, a wrong passcode, a tampered ciphertext, a v4 envelope whose
     * phrase is not qualified, and an unknown version. The store and the current set stay as they were.
     */
    @Test
    fun a3_aCipherThatDoesNotOpenIsRefusedAndWritesNothing() {
        val s = seeded()
        val before = currentKey(s)
        val files = setFiles()
        fun assertRefused(code: String, body: JSONObject) {
            val d = PwaSyncCipher.decide(s, body)
            assertEquals(code, refusedCode(d))
            assertEquals(before, currentKey(s))
            assertEquals(files, setFiles())
        }
        assertRefused("unlock_failed", cipherBody(v4(phraseB), pass = null))
        assertRefused("unlock_failed", cipherBody(v4(phraseB), pass = "000000"))
        val tampered = v4(phraseB)
        val ct = java.util.Base64.getDecoder().decode(tampered.getString("ct"))
        ct[0] = (ct[0].toInt() xor 0x01).toByte()
        assertRefused("unlock_failed", cipherBody(tampered.put("ct", java.util.Base64.getEncoder().encodeToString(ct))))
        assertRefused("verify_failed", cipherBody(v4("not a phrase at all")))
        assertRefused("bad_request", cipherBody(v4(phraseB).put("v", 2)))
        assertRefused("bad_request", cipherBody(v4(phraseB).put("v", 5)))
    }

    /**
     * A4: the store's residual states do not refuse a valid cipher write: a damaged pointer, a pointer that is missing beside a set, and the identity
     * cleared marker. Each commits the new version and makes it current. (The vault's own states are not read by this decision at all.)
     */
    @Test
    fun a4_aResidualStoreStateDoesNotRefuseAValidCipherWrite() {
        // a) the pointer is damaged
        run {
            val s = seeded()
            File(setDir(), "current.v1").writeText("garbage", Charsets.UTF_8)
            assertTrue(s.current() is MnemonicSetStore.Current.Unknown)
            val d = applied(PwaSyncCipher.decide(s, cipherBody(v4(phraseA))))
            assertTrue("damaged pointer", d.committed)
            assertEquals(MnemonicSetStore.Kind.V3, (s.current() as MnemonicSetStore.Current.Found).kind)
        }
        // b) the pointer is missing beside a set
        run {
            val s = seeded()
            assertTrue(File(setDir(), "current.v1").delete())
            assertTrue(s.current() is MnemonicSetStore.Current.Unknown)
            val d = applied(PwaSyncCipher.decide(s, cipherBody(v4(phraseA))))
            assertTrue("missing pointer", d.committed)
            assertEquals(MnemonicSetStore.Kind.V3, (s.current() as MnemonicSetStore.Current.Found).kind)
        }
        // c) the identity cleared marker is present
        run {
            val s = seeded()
            File(setDir(), MnemonicSetStore.IDENTITY_CLEARED).writeText("cleared", Charsets.UTF_8)
            val d = applied(PwaSyncCipher.decide(s, cipherBody(v4(phraseA))))
            assertTrue("identity cleared marker", d.committed)
            assertFalse(File(setDir(), MnemonicSetStore.IDENTITY_CLEARED).exists())
        }
    }

    /**
     * A5: a write that cannot be stored is still an applied decision for the phrase's account, with the key for the in-memory initialisation (step 7),
     * and its answer is write_failed with the reason. The store is a file, so no set can be written.
     */
    @Test
    fun a5_aWriteFailureStillHandsTheDecidedKeyToTheInitialisation() {
        val blocker = File(tmp.root, "blocked-store")
        blocker.writeText("not a directory", Charsets.UTF_8)
        val s = MnemonicSetStore(blocker)
        val plain = applied(PwaSyncCipher.decide(s, plainBody(phraseA)))
        assertFalse(plain.committed)
        assertEquals(eoaA, plain.eoa)
        assertEquals("storage_write", plain.writeReason)
        assertNull(plain.outcome)
        assertTrue(plain.key.contentEquals(checkNotNull(MnemonicDerivation.deriveKey(phraseA))))
        val cipher = applied(PwaSyncCipher.decide(s, cipherBody(v4(phraseA))))
        assertFalse(cipher.committed)
        assertEquals(eoaA, cipher.eoa)
        assertEquals("storage_write", cipher.writeReason)
        assertTrue(cipher.key.contentEquals(checkNotNull(MnemonicDerivation.deriveKey(phraseA))))
    }

    /**
     * A5b: the pointer write fails after the new set file is moved into place (the pointer's temp name is a directory, as in a real failure). The write
     * is not committed, the current set stays as it was, and the set's temp file is gone. The store numbers a new set after the files on disk, so a
     * target name cannot be occupied; the pointer is the step that fails.
     */
    @Test
    fun a5b_aFailedCommitKeepsTheCurrentSet() {
        val s = seeded()
        val before = currentKey(s)
        File(setDir(), "current.v1.tmp").mkdirs()
        val d = applied(PwaSyncCipher.decide(s, cipherBody(v4(phraseA))))
        assertFalse(d.committed)
        assertEquals("storage_write", d.writeReason)
        assertEquals(before, currentKey(s))
        assertFalse(File(setDir(), "set.$eoaA.v3.1.v1.tmp").exists())
    }

    /** A6: the sequence is never read: a missing, negative, or out-of-range value does not refuse a valid sync. */
    @Test
    fun a6_aSequenceIsNeverReadAndNeverRefuses() {
        val seqs: List<Any> = listOf(-1L, 9007199254740992L, "x", 1.0, JSONObject.NULL)
        for (seq in seqs) {
            val s = storeIn("seq-${seq.hashCode()}")
            val d = applied(PwaSyncCipher.decide(s, plainBody(phraseA, mapOf("seq" to seq))))
            assertTrue("seq=$seq", d.committed)
        }
        val none = applied(PwaSyncCipher.decide(storeIn("seq-none"), plainBody(phraseA)))
        assertTrue(none.committed)
    }

    /**
     * A7: a nested phrase, a non-string passcode, and a phrase next to a cipher object are bad_request. A cipher without a passcode is unlock_failed.
     */
    @Test
    fun a7_aNestedPhraseOrNonStringPasscodeIsBadRequest() {
        val s = storeIn()
        assertEquals("bad_request", refusedCode(PwaSyncCipher.decide(s, plainBody("x").put("phrase", JSONObject().put("phrase", phraseA)))))
        assertEquals("bad_request", refusedCode(PwaSyncCipher.decide(s, cipherBody(v4(phraseA), pass = 123456))))
        val nestedInCipher = v4(phraseA).put("phrase", phraseA)
        assertEquals("bad_request", refusedCode(PwaSyncCipher.decide(s, cipherBody(nestedInCipher))))
        assertEquals("bad_request", refusedCode(PwaSyncCipher.decide(s, cipherBody(v4(phraseA)).put("phrase", phraseA))))
        assertEquals("unlock_failed", refusedCode(PwaSyncCipher.decide(s, cipherBody(v4(phraseA), pass = null))))
        assertEquals(emptyList<String>(), setFiles())
    }

    /** Ciphertext in, ciphertext out: the envelope stored is the one sent, and the preread's source (the current set) returns the same fields. */
    @Test
    fun ciphertextInCiphertextOut() {
        val s = storeIn()
        val sent = v4(phraseA)
        val d = applied(PwaSyncCipher.decide(s, cipherBody(sent)))
        assertTrue(d.committed)
        assertEquals(MnemonicSetStore.Kind.V3, (s.current() as MnemonicSetStore.Current.Found).kind)
        val stored = JSONObject((s.current() as MnemonicSetStore.Current.Found).value)
        val keys = sent.keys().asSequence().toList()
        assertEquals(keys.size, stored.length())
        for (k in keys) assertEquals("field $k", sent.get(k).toString(), stored.get(k).toString())
        assertFalse(stored.has("phrase"))
    }

    /** V3 is read only: a v3 envelope opens and is stored as sent; its `eoa` rebuilds the AAD and does not name the account. */
    @Test
    fun v3IsOpenedAndStoredAsSentAndItsEoaDoesNotNameTheAccount() {
        val s = storeIn()
        val other = "0x2222222222222222222222222222222222222222"
        val sent = v3(other, phraseA)
        val d = applied(PwaSyncCipher.decide(s, cipherBody(sent)))
        assertTrue(d.committed)
        assertEquals(eoaA, d.eoa)
        assertEquals(eoaA, (s.current() as MnemonicSetStore.Current.Found).eoa)
        assertEquals(MnemonicSetStore.Kind.V3, (s.current() as MnemonicSetStore.Current.Found).kind)
        assertEquals(listOf("set.$eoaA.v3.1.v1"), setFiles())
    }

    /** An identical envelope is idempotent: the second sync adds no version. */
    @Test
    fun anIdenticalEnvelopeIsIdempotent() {
        val s = storeIn()
        val env = v4(phraseA)
        assertEquals(NativeWalletVault.SyncOutcome.UPDATED, applied(PwaSyncCipher.decide(s, cipherBody(env))).outcome)
        assertEquals(NativeWalletVault.SyncOutcome.IDEMPOTENT, applied(PwaSyncCipher.decide(s, cipherBody(env))).outcome)
        assertEquals(listOf("set.$eoaA.v3.1.v1"), setFiles())
        assertEquals(1, (s.current() as MnemonicSetStore.Current.Found).version)
    }

    /** A different account's envelope gets its own set and the older set is kept byte for byte. */
    @Test
    fun anotherAccountGetsItsOwnSetAndKeepsTheOld() {
        val s = storeIn()
        applied(PwaSyncCipher.decide(s, cipherBody(v4(phraseA))))
        val oldBytes = File(setDir(), "set.$eoaA.v3.1.v1").readBytes()
        val d = applied(PwaSyncCipher.decide(s, cipherBody(v4(phraseB))))
        assertTrue(d.committed)
        assertTrue(oldBytes.contentEquals(File(setDir(), "set.$eoaA.v3.1.v1").readBytes()))
        val c = s.current() as MnemonicSetStore.Current.Found
        assertEquals(derivedOf(phraseB), c.eoa)
        assertEquals(1, c.version)
    }

    /** The fixture's constant account is the one its phrase derives (a check on the fixture, not on the decision). */
    @Test
    fun theFixtureDerivesItsAccount() {
        assertEquals(eoaA, derivedOf(phraseA))
    }

    /** The decision reads no `eoa` or `seq` from the request and never logs; the passcode is only passed in memory. */
    @Test
    fun theDecisionFileReadsNoRequestAccountOrSequence() {
        val src = File("src/main/java/network/conet/chat/nativekey/PwaSyncCipher.kt").readText(Charsets.UTF_8)
        assertFalse(src.contains("Log."))
        assertFalse(src.contains("println"))
        assertFalse(src.contains("body.opt(\"seq\")"))
        assertFalse(src.contains("body.optString(\"eoa\""))
        assertFalse(src.contains("body.opt(\"eoa\")"))
        assertTrue(src.contains("MnemonicDerivation.deriveKey"))
    }

    /** The bridge writes only the store for a phrase sync (unchanged guard, D116 keeps the init PGP write). */
    @Test
    fun theBridgeWritesOnlyTheStoreForAPhraseSync() {
        val module = File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText(Charsets.UTF_8)
        assertFalse(module.contains("vault.syncPhrase("))
        assertTrue(module.contains("NativeWallet.pgpFor(ctx, eoa).put(eoa, armor, passphrase)"))
    }
}
