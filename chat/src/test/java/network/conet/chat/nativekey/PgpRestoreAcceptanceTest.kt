package network.conet.chat.nativekey

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/**
 * Acceptance group F (spec §25.30.8, registered r3o): every case of `pgp-restore-acceptance-vectors.v1.json` (59 cases,
 * synthetic, sha256 826603a1 pinned to SHA256-CURRENT) run against [PgpRestoreMachine] through [PgpRestoreHarness]. Each step result and
 * the final state must match the vector item by item. The same cases run on a device in `PgpRestoreAcceptanceDeviceTest`.
 */
class PgpRestoreAcceptanceTest {
    private val raw = File(System.getenv("PGP_RESTORE_VECTORS") ?: "../spec/pgp-restore-acceptance-vectors.v1.json").readBytes()
    private val doc = JSONObject(String(raw, Charsets.UTF_8))
    private val password: String = JSONObject(
        String(File("../spec/pgp-backup-compat-vectors.v1.json").readBytes(), Charsets.UTF_8),
    ).getJSONArray("positives").getJSONObject(0).getString("passwordString")

    // J769 F3: D-04 and D-05 are known stale (target undetermined, the shared vector redo is pending, D284).
    // J801 A3 / J789 (Peter 2026-12-08): every vector step that pins a failed state (restore_failed, uiKey, offerEntry, failed code) is stale
    // against the neutral no-data form (undetermined, not_ready, no entry, no uiKey); the shared vector redo (D284) is pending.
    private val knownStale = setOf("D-04", "D-05", "M-01", "M-02", "D-01", "D-02", "D-03", "F-01", "F-02", "F-03", "E-12", "P-01", "P-02", "Q-01", "Q-02", "Q-05", "S-01")

    // J840 (总 PM 续单 2026-12-08): D-04 and D-05 keep the whole-id exemption. Their machine step and final state differ beyond uiKey
    // (undetermined and pgp_backup_malformed for a malformed backup, against the vector's failed and decrypt_failed). The other fifteen are exempt in uiKey only.
    private val wholeIdStale = setOf("D-04", "D-05")

    private fun sha256Hex(b: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }

    /**
     * The mismatches of one case: the step count, each step and the final state. [exemptUiKey] removes every `uiKey` field on both sides (at any depth),
     * so a KNOWN_STALE id is judged on its other fields alone.
     */
    private fun mismatchesOf(id: String, expected: JSONObject, actualSteps: JSONArray, actualFinal: JSONObject, exemptUiKey: Boolean): List<String> {
        fun view(v: Any?): Any? = if (exemptUiKey) withoutUiKey(v) else v
        val expSteps = expected.getJSONArray("stepResults")
        if (expSteps.length() != actualSteps.length()) return listOf("$id: step count ${actualSteps.length()} != ${expSteps.length()}")
        val out = mutableListOf<String>()
        for (j in 0 until expSteps.length()) {
            val e = expSteps.getJSONObject(j)
            val a = actualSteps.getJSONObject(j)
            if (!PgpRestoreHarness.jsonEq(view(e), view(a))) out += "$id step $j: expected $e got $a"
        }
        val finalExpected = expected.getJSONObject("final")
        if (!PgpRestoreHarness.jsonEq(view(finalExpected), view(actualFinal))) out += "$id final: expected $finalExpected got $actualFinal"
        return out
    }

    /** A copy of [v] with every `uiKey` field removed, at any depth. */
    private fun withoutUiKey(v: Any?): Any? = when (v) {
        is JSONObject -> JSONObject().also { o -> v.keys().asSequence().filter { it != "uiKey" }.forEach { k -> o.put(k, withoutUiKey(v.get(k))) } }
        is JSONArray -> JSONArray().also { a -> for (i in 0 until v.length()) a.put(withoutUiKey(v.get(i))) }
        else -> v
    }

    /** A harness whose devices are fresh JVM doubles. */
    private fun harness(): PgpRestoreHarness {
        val wraps = HashMap<String, NativeTestWrap>()
        val files = HashMap<String, NativeTestFiles>()
        return PgpRestoreHarness(
            doc,
            password,
            { id -> wraps.getOrPut(id) { NativeTestWrap() } },
            { id -> files.getOrPut(id) { NativeTestFiles() } },
        )
    }

    @Test
    fun theVectorFileIsTheHashedCopy() {
        assertEquals("826603a16ec6b18a440352563fd94cb987342227d5ce62a4b101a494c82c0c68", sha256Hex(raw))
        assertEquals(59, doc.getJSONArray("cases").length())
    }

    @Test
    fun everyAcceptanceCaseMatchesItsStepResultsAndFinalState() {
        val cases = doc.getJSONArray("cases")
        val failingIds = mutableSetOf<String>()
        // J832 (D304 p4): a KNOWN_STALE id other than D-04 and D-05 is exempt only in its uiKey fields; its other fields are compared as for every other id.
        val unexempt = mutableListOf<String>()
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val id = c.getString("id")
            val (actualSteps, actualFinal) = harness().run(c.getJSONObject("input").getJSONArray("steps"))
            val expected = c.getJSONObject("expect")
            val full = mismatchesOf(id, expected, actualSteps, actualFinal, exemptUiKey = false)
            if (full.isNotEmpty()) failingIds += id
            unexempt += when (id) {
                in wholeIdStale -> emptyList()
                in knownStale -> mismatchesOf(id, expected, actualSteps, actualFinal, exemptUiKey = true)
                else -> full
            }
        }
        // The failing set (every field) must equal the list, and no other id may differ in anything but uiKey.
        assertEquals("failing ids must equal the KNOWN_STALE list", knownStale, failingIds)
        assertTrue("a KNOWN_STALE id other than D-04 and D-05 may differ only in uiKey; other differences: $unexempt", unexempt.isEmpty())
    }

    @Test
    fun theWalletIsNeverWrittenByAnyCase() {
        // walletWrites is 0 in every vector final state (T-190); the machine has no wallet write path at all.
        val cases = doc.getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val final = cases.getJSONObject(i).getJSONObject("expect").getJSONObject("final")
            assertEquals(0, final.getJSONObject("counters").getInt("walletWrites"))
        }
    }

    /**
     * S2a (D481 续): the test-side counter model and the machine each give the vector's nine counters for every case: 59 cases x 9 names = 531
     * occurrences, each compared with the vector's expected value. The model is never read from the machine's counters.
     */
    @Test
    fun theTestSideCounterModelAndTheMachineMatchEveryVectorCounter() {
        val names = listOf(
            "keygen", "onchainWrites", "backupWrites", "registrations", "replacements",
            "localWrites", "pendingDiscarded", "externalWrites", "walletWrites",
        )
        val cases = doc.getJSONArray("cases")
        val failures = mutableListOf<String>()
        var occurrences = 0
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val id = c.getString("id")
            val want = c.getJSONObject("expect").getJSONObject("final").getJSONObject("counters")
            val (model, machine) = harness().countersOf(c.getJSONObject("input").getJSONArray("steps"))
            for (n in names) {
                occurrences++
                if (model.getInt(n) != want.getInt(n)) failures += "$id $n: model ${model.getInt(n)} vector ${want.getInt(n)}"
                if (machine.getInt(n) != want.getInt(n)) failures += "$id $n: machine ${machine.getInt(n)} vector ${want.getInt(n)}"
            }
        }
        assertEquals(531, occurrences)
        assertTrue("counter mismatches (model or machine against the vector): $failures", failures.isEmpty())
    }

    companion object {
        /** The steps of one case, by id, for other JVM tests that reuse the vector's scenarios. */
        internal fun stepsOf(doc: JSONObject, id: String): JSONArray {
            val cases: JSONArray = doc.getJSONArray("cases")
            return (0 until cases.length()).map { cases.getJSONObject(it) }.first { it.getString("id") == id }
                .getJSONObject("input").getJSONArray("steps")
        }
    }
}
