package network.conet.chat.nativekey

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The P-IMP-PGP restore commands (§25.35) against the bridge vectors, group C. Each in-scope case builds the chain state the
 * case describes, runs the command through the real machine, and compares the ack result or the event with the vector.
 * `pgpIdentityCreate` (C-10 to C-24) is the chain write path, which is not implemented: it is covered by the refusal test only.
 */
class PgpRestoreBridgeTest {
    private val acceptance = JSONObject(
        String(File(System.getenv("PGP_RESTORE_VECTORS") ?: "../spec/pgp-restore-acceptance-vectors.v1.json").readBytes(), Charsets.UTF_8),
    )
    private val bridge = JSONObject(
        String(File(System.getenv("PGP_BRIDGE_VECTORS") ?: "../spec/pgp-bridge-command-vectors.v1.json").readBytes(), Charsets.UTF_8),
    )
    private val backupCompat = JSONObject(
        String(File(System.getenv("PGP_BACKUP_VECTORS") ?: "../spec/pgp-backup-compat-vectors.v1.json").readBytes(), Charsets.UTF_8),
    )
    private val password = backupCompat.getJSONArray("positives").getJSONObject(0).getString("passwordString")
    private val account = acceptance.getJSONObject("syntheticAccount").getString("address").lowercase()

    companion object {
        /**
         * 已知陈旧向量清单（J769 F1–F7，J751 裁定）。键为用例 id，值为原因。每条都是向量现钉值与目标形态不符（目标值见 J776、J769 Fx），
         * 向量由 D284 统一重做并同钉后移出本清单。断言规则（bridge 向量 C-01..C-09）：本文件逐例比对后，失败集必须恰好等于本清单；清单外的失败即红，清单内意外通过也红。
         */
        val KNOWN_STALE: Map<String, String> = mapOf(
            "C-01" to "backup_missing 向量现钉 state=failed、failureClass、offerEntry=true、uiKey restore_failed；目标形态 undetermined/not_ready/offerEntry=false/无 uiKey 无 failureClass（J789、J801 A3、J751 补充二③，向量待 D284 重做）",
            "C-02" to "first_identity 向量现钉值；目标形态 undetermined/not_ready/offerEntry=false/uiKey=null（J776、J769 F1，向量待 D284 重做）",
            "C-07" to "fingerprint_mismatch 向量现钉 state=failed、failureClass、uiKey restore_failed；目标形态 undetermined/not_ready/无 uiKey 无 failureClass（J769 F4、J789、J801 A3，向量待 D284 重做）",
            "C-08" to "registration_missing 向量现钉 pgp_registration_missing／failed；目标形态 not_ready／undetermined（J776、J769 F1，向量待 D284 重做）",
            "C-09" to "备份解不开向量现钉 state=failed、pgp_backup_undecryptable、uiKey restore_failed；目标形态 undetermined/not_ready/无 uiKey（J789、J751 补充二③、J801 A3，向量待 D284 重做）",
        )
    }

    /** The fields of an expected vector object that the bridge answers, compared one by one; absent or null means no such key. */
    private fun mismatches(expected: JSONObject, got: JSONObject, keys: List<String>): List<String> = keys.mapNotNull { k ->
        val want = expected.opt(k).takeUnless { it == null || it == JSONObject.NULL }
        val have = got.opt(k).takeUnless { it == null || it == JSONObject.NULL }
        if (want == have) null else "$k: want=$want got=$have"
    }

    private fun identityOf(name: String) = PgpIdentity(
        acceptance.getJSONObject("identities").getJSONObject(name).getString("fingerprint"),
        acceptance.getJSONObject("identities").getJSONObject(name).getString("subkeyKeyID"),
    )

    private fun backupOf(label: String): String = acceptance.getJSONObject("backups").getJSONObject(label).getString("base64")

    /** A chain that is what the case describes: readable or not, with or without an identity and a backup. */
    private class FakeChain(
        private val readable: Boolean,
        private val backupReadable: Boolean,
        private val id: PgpIdentity?,
        private val text: String,
    ) : PgpRestoreChain {
        override fun chainReadable(): Boolean = readable
        override fun backupReadable(): Boolean = backupReadable
        override fun version(): Long = 0L
        override fun identity(): PgpIdentity? = id
        override fun backupText(): String = text
        override fun write(identity: PgpIdentity, backupText: String) = error("the restore never writes the chain")
    }

    private fun machineFor(chain: PgpRestoreChain, files: NativeTestFiles, wrap: NativeTestWrap = NativeTestWrap()): PgpRestoreMachine = PgpRestoreMachine(
        chain = chain,
        wallet = object : PgpRestoreWallet {
            override fun ready(): Boolean = true
            override fun passwordString(): String? = password
        },
        keys = object : PgpRestoreKeys {
            override fun newKey(deviceId: String): PgpNewKey = error("the restore never generates a key")
        },
        ivFor = { error("the restore never writes a backup") },
        devices = mapOf(PgpRestoreBridge.DEVICE to PgpRestoreDevice(PgpRestoreBridge.DEVICE, account, wrap, files)),
    )

    private fun seedActive(machine: PgpRestoreMachine, backupLabel: String) {
        val bytes = NativePgpBackup.decryptArmorAny(listOf(password), backupOf(backupLabel)) ?: error("synthetic backup did not decrypt")
        val armor = try { String(bytes, Charsets.UTF_8) } finally { bytes.fill(0) }
        assertEquals(NativePgpVault.Put.OK, machine.devices.getValue(PgpRestoreBridge.DEVICE).active.put(account, armor, ""))
    }

    /** The chain state each in-scope group C case describes. */
    private fun chainFor(caseId: String): PgpRestoreChain = when (caseId) {
        "C-01" -> FakeChain(true, true, identityOf("P3"), "")                        // backup missing
        "C-02" -> FakeChain(true, true, null, "")                                     // no record: first identity
        "C-03" -> FakeChain(false, false, null, "")                                   // read failed: undetermined
        "C-06" -> FakeChain(true, true, identityOf("P3"), backupOf("B_P3_UNDER_A"))   // ok
        "C-07" -> FakeChain(true, true, identityOf("P4"), backupOf("B_P3_UNDER_A"))   // fingerprint mismatch
        "C-08" -> FakeChain(true, true, null, backupOf("B_P3_UNDER_A"))               // backup without registration
        "C-09" -> FakeChain(true, true, identityOf("P3"), backupOf("B_WRONG_PW"))     // undecryptable (wrong password, GCM fails)
        else -> error("no chain for $caseId")
    }

    private fun caseById(id: String): JSONObject {
        val cases = bridge.getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            if (c.getString("id") == id) return c
        }
        error("no case $id")
    }

    /** J751 A-1 (D-04, D-05): a backup that strict base64 refuses is the neutral no-data form: not failed, no uiKey, no failureClass, no offer. */
    @Test
    fun malformedBackupIsTheNeutralNoDataForm() {
        val chain = FakeChain(true, true, identityOf("P3"), "not-base64 !!")
        val got = PgpRestoreBridge.evaluate(machineFor(chain, NativeTestFiles()))
        assertEquals("undetermined", got.getString("state"))
        assertEquals("not_ready", got.getString("code"))
        assertFalse(got.getBoolean("offerEntry"))
        assertTrue("uiKey is absent", got.isNull("uiKey"))
        assertFalse("no failureClass (J769 F4)", got.has("failureClass"))
    }

    /** J751 A-4: a failed chain read or a failed IPFS (backup) read is undetermined, never a failure or an offer; the fake chain throws on any write. */
    @Test
    fun chainOrBackupReadFailureIsUndeterminedAndWritesNothing() {
        val text = backupOf("B_WRONG_PW")
        for (chain in listOf(FakeChain(false, true, identityOf("P3"), text), FakeChain(true, false, identityOf("P3"), text))) {
            val got = PgpRestoreBridge.evaluate(machineFor(chain, NativeTestFiles()))
            assertEquals("undetermined", got.getString("state"))
            assertFalse(got.getBoolean("offerEntry"))
            assertFalse("no failureClass (J769 F4)", got.has("failureClass"))
        }
    }

    @Test
    fun evaluateCasesMatchTheVectorAckAndWriteNothing() {
        for (id in listOf("C-01", "C-03")) {
            val c = caseById(id)
            val files = NativeTestFiles()
            val machine = machineFor(chainFor(id), files)
            val got = PgpRestoreBridge.evaluate(machine)
            val want = c.getJSONObject("expect").getJSONObject("ack").getJSONObject("result")
            // J789 / J801 A3: C-01 (backup missing) is a failed recovery, so it is the neutral no-data form (KNOWN_STALE C-01).
            val neutral = id == "C-01"
            assertEquals(id, if (neutral) "undetermined" else want.getString("state"), got.getString("state"))
            // J751 A-2 (J769 F4): the evaluate result never carries a failureClass (the vector's own failureClass is the old form, see KNOWN_STALE C-01).
            assertFalse("$id: evaluate carries no failureClass", got.has("failureClass"))
            assertEquals(id, if (neutral) "not_ready" else want.optString("code", "").ifEmpty { null }, got.optString("code", "").ifEmpty { null })
            assertEquals(id, if (neutral) false else want.getBoolean("offerEntry"), got.getBoolean("offerEntry"))
            assertEquals(id, if (neutral) null else want.optString("uiKey", "").ifEmpty { null }, got.optString("uiKey", "").ifEmpty { null })
            if (id == "C-02") {
                assertEquals("undetermined", got.getString("state"))
                assertEquals("not_ready", got.getString("code"))
                assertFalse("first_identity is not a public state", got.toString().contains("first_identity"))
            }
            // Evaluation is read only: nothing is written to the native store.
            assertTrue("$id wrote nothing", files.map.isEmpty())
            assertEquals(0, machine.counters.localWrites)
        }
    }

    @Test
    fun confirmedMissingIdentityRestoreIsNeutralAndDoesNotCreateOrClaimAKey() {
        val files = NativeTestFiles()
        val machine = machineFor(chainFor("C-02"), files)
        val event = PgpRestoreBridge.restore(machine)
        assertEquals("not_ready", event.getString("code"))
        assertEquals("undetermined", event.getString("state"))
        assertFalse(event.toString().contains("first_identity"))
        assertFalse(event.has("uiKey"))
        assertEquals(0, machine.counters.localWrites)
        assertTrue("restore does not create a key", files.map.isEmpty())
    }

    @Test
    fun aMatchingEvaluationIsOkAndStillWritesNothing() {
        val files = NativeTestFiles()
        val machine = machineFor(chainFor("C-06"), files)
        val got = PgpRestoreBridge.evaluate(machine)
        assertEquals("ok", got.getString("state"))
        assertTrue(files.map.isEmpty())
        assertEquals(0, machine.counters.localWrites)
    }

    @Test
    fun restoreCasesSendTheVectorEventCodeAndWriteOnlyOnAMatch() {
        for (id in listOf("C-06", "C-07", "C-08", "C-09")) {
            val c = caseById(id)
            val wantCode = c.getJSONObject("expect").getJSONArray("events").getJSONObject(0).getString("code")
            val files = NativeTestFiles()
            val machine = machineFor(chainFor(id), files)
            val event = PgpRestoreBridge.restore(machine)
            if (id !in KNOWN_STALE) assertEquals(id, wantCode, event.getString("code"))
            assertFalse("$id: a restore result carries no failureClass (J769 F4)", event.has("failureClass"))
            if (wantCode == "ok") {
                assertEquals(id, 1, machine.counters.localWrites)
                assertTrue(id, files.map.isNotEmpty())
            } else {
                assertEquals(id, 0, machine.counters.localWrites)
                assertTrue("$id wrote nothing", files.map.isEmpty())
            }
        }
    }

    @Test
    fun actualRestoreBridgeReturnsAlreadyExistsOnlyForTheVerifiedSameActivePgpIdentity() {
        val files = NativeTestFiles()
        val machine = machineFor(chainFor("C-06"), files)
        seedActive(machine, "B_P3_UNDER_A")
        val before = files.map.mapValues { it.value.toList() }

        val event = PgpRestoreBridge.restore(machine)

        assertEquals("already_exists", event.getString("code"))
        assertEquals("ok", event.getString("state"))
        assertEquals("same local PGP fingerprint and subkey; no rewrite", 0, machine.counters.localWrites)
        assertEquals(before, files.map.mapValues { it.value.toList() })
    }

    @Test
    fun differentOrLockedActivePgpIdentityIsNeverAlreadyExists() {
        val differentFiles = NativeTestFiles()
        val different = machineFor(chainFor("C-06"), differentFiles)
        seedActive(different, "B_P4_UNDER_A")
        val differentEvent = PgpRestoreBridge.restore(different)
        assertEquals("pgp_locked", differentEvent.getString("code"))
        assertEquals(0, different.counters.localWrites)

        val wrap = NativeTestWrap()
        val lockedFiles = NativeTestFiles()
        val locked = machineFor(chainFor("C-06"), lockedFiles, wrap)
        seedActive(locked, "B_P3_UNDER_A")
        assertTrue(wrap.deleteKey())
        val lockedEvent = PgpRestoreBridge.restore(locked)
        assertEquals("pgp_locked", lockedEvent.getString("code"))
        assertEquals(0, locked.counters.localWrites)
    }

    @Test
    fun confirmedMissingIdentityEvaluationIsNeutralAndDoesNotOfferPageCreation() {
        val files = NativeTestFiles()
        val machine = machineFor(chainFor("C-02"), files)
        val got = PgpRestoreBridge.evaluate(machine, legacy = "ABSENT", chain = "unregistered")
        assertEquals("undetermined", got.getString("state"))
        assertEquals("not_ready", got.getString("code"))
        assertFalse(got.getBoolean("offerEntry"))
        assertEquals(org.json.JSONObject.NULL, got.opt("uiKey"))
        assertFalse(got.toString().contains("first_identity"))
        assertEquals("ABSENT", got.getString("legacy"))
        assertEquals("unregistered", got.getString("chain"))
        assertTrue("evaluation remains read-only", files.map.isEmpty())
        assertEquals(0, machine.counters.localWrites)
    }

    @Test
    fun aFailedRestoreIsTheNeutralNoDataFormWithNoEntryNoUiKeyAndNoFailureClass() {
        // J769 F4: a restore result never carries a failureClass (vector C-07 is known stale, see KNOWN_STALE).
        val files = NativeTestFiles()
        val machine = machineFor(chainFor("C-07"), files)
        val event = PgpRestoreBridge.restore(machine)
        // J789 / J801 A3 / Peter 2026-12-08: a failed recovery shows the no-data form. The machine still records failed (SDK internal only).
        assertEquals("undetermined", event.getString("state"))
        assertEquals("not_ready", event.getString("code"))
        assertFalse(event.has("uiKey"))
        assertFalse(event.has("failureClass"))
        assertEquals("failed", machine.devices.getValue(PgpRestoreBridge.DEVICE).ui.state)
        assertTrue("a failed restore wrote nothing", files.map.isEmpty())
    }

    /** J789 / J801 A3: the same no-data form for the other failed recoveries, each writing nothing (C-09 backup undecryptable, C-08 no registration). */
    @Test
    fun everyFailedRecoveryIsTheNeutralNoDataFormAndWritesNothing() {
        for (id in listOf("C-08", "C-09")) {
            val files = NativeTestFiles()
            val machine = machineFor(chainFor(id), files)
            val event = PgpRestoreBridge.restore(machine)
            assertEquals(id, "undetermined", event.getString("state"))
            assertEquals(id, "not_ready", event.getString("code"))
            assertFalse(id, event.has("uiKey"))
            assertFalse(id, event.has("failureClass"))
            assertEquals(id, 0, machine.counters.localWrites)
            assertTrue("$id wrote nothing", files.map.isEmpty())
        }
    }

    /** A failed copy key is not exposed: the machine's copy for the failed state is absent (the bridge never shows restore_failed). */
    @Test
    fun aFailedUiHasNoCopyKey() {
        assertEquals(null, PgpRestoreUi(state = "failed").uiKey())
    }

    /** J801 (pgp_locked keeps undetermined): a different or locked active identity is undetermined with its own code and the retry copy, never neutral. */
    @Test
    fun pgpLockedStaysUndeterminedAndIsNotNeutralised() {
        val different = machineFor(chainFor("C-06"), NativeTestFiles())
        seedActive(different, "B_P4_UNDER_A")
        val event = PgpRestoreBridge.restore(different)
        assertEquals("undetermined", event.getString("state"))
        assertEquals("pgp_locked", event.getString("code"))
        assertEquals("chat.restore_retry.body", event.getString("uiKey"))
    }

    @Test
    fun theVectorComparisonFailureSetIsExactlyTheKnownStaleList() {
        val failures = mutableMapOf<String, List<String>>()
        val evalKeys = listOf("state", "failureClass", "code", "offerEntry", "uiKey")
        val restoreKeys = listOf("code", "state", "failureClass", "uiKey")
        for (id in listOf("C-01", "C-02", "C-03")) {
            val want = caseById(id).getJSONObject("expect").getJSONObject("ack").getJSONObject("result")
            val got = PgpRestoreBridge.evaluate(machineFor(chainFor(id), NativeTestFiles()))
            mismatches(want, got, evalKeys).takeIf { it.isNotEmpty() }?.let { failures[id] = it }
        }
        for (id in listOf("C-06", "C-07", "C-08", "C-09")) {
            val want = caseById(id).getJSONObject("expect").getJSONArray("events").getJSONObject(0)
            val got = PgpRestoreBridge.restore(machineFor(chainFor(id), NativeTestFiles()))
            mismatches(want, got, restoreKeys).takeIf { it.isNotEmpty() }?.let { failures[id] = it }
        }
        assertTrue("清单外失败：$failures", failures.keys.all { it in KNOWN_STALE })
        assertTrue("清单内意外通过：${KNOWN_STALE.keys - failures.keys}", KNOWN_STALE.keys.all { it in failures })
        assertEquals(KNOWN_STALE.keys.sorted(), failures.keys.sorted())
    }

    @Test
    fun theGateRefusesEvaluateAndRestoreBeforeAnyPayloadInG1AndG0() {
        // C-04 and C-05 (and C-23, C-24 for the create command): the gate answers, nothing else runs.
        for (command in listOf("pgpRestoreEvaluate", "pgpRestore")) {
            assertEquals(NoKeyGate.Route.NO_KEY, NoKeyGate.route(command))
            assertEquals("not_ready", NoKeyGate.answerFor(command, NoKeyGate.Gate.G1))
            assertEquals("no_key", NoKeyGate.answerFor(command, NoKeyGate.Gate.G0))
        }
    }

    @Test
    fun theChainWriteCommandIsNotImplementedAndTheChainIsNotTouched() {
        // The write path (pgpIdentityCreate, C-10 to C-22) is pending approval (§25.44). The adapter refuses any write.
        val chain = AddressPgpChain.read(account, AddressPgpConfig("0x684b0ac760cEE9c9b85de36d69746420648Cf9e2", emptyList())) {
            error("no endpoint")
        }
        try {
            chain.write(identityOf("P3"), "x")
            throw AssertionError("the chain write must be refused")
        } catch (e: IllegalStateException) {
            assertTrue(e.message!!.contains("not implemented"))
        }
        assertFalse(chain.chainReadable())
    }
}
