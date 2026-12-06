package network.conet.chat.nativekey

import network.conet.chat.BridgeCommandTable
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/**
 * T-160, T-161 (spec 25.26.4c), 25.52BK (r3di), 25.52BL (r3dj), 25.52BO.1 and 25.52BP.1 (r3dl, r3dm) against `spec/gate-state-vectors.v2.json`
 * (r3pb: the authoritative file, sha256 b2434150…, 144 cases; the v1 file 83ae0be1… is superseded).
 * G0 cases answer `no_key`; G1 cases answer `not_ready`, except `init` (EOA check) and the status queries (table D).
 *
 * The 24 cases with `forbiddenCodes` (25.52BK.2) are shell-layer actions that the gate does not refuse. The SDK does not register them, so an
 * SDK name outside the command table is answered `unknown_command` before the gate (25.52AT.1, AT.2). Such a case asserts `gateRefused` false and
 * that the answer is none of `forbiddenCodes`. The other cases are decided by name and gate only.
 */
class GateStateVectorsTest {
    private val bytes = File(System.getenv("GATE_STATE_VECTORS") ?: "../spec/gate-state-vectors.v2.json").readBytes()
    private val v = JSONObject(String(bytes, Charsets.UTF_8))
    private val cases = v.getJSONArray("cases")
    /** 25.52CK.3 (r3ek): the names the inner layer answers unknown_command before the gate, in every state. */
    private val innerUnknown: Set<String> =
        v.getJSONObject("innerUnknown").getJSONArray("names").let { a -> (0 until a.length()).map { a.getString(it) }.toSet() }

    companion object {
        /**
         * 已知陈旧向量清单。键为用例 id，值为原因与待办编号。每条都是向量本身与现行规范不一致，不是 SDK 缺口，也不是回归。
         * 断言规则：逐例运行后，失败集必须恰好等于本清单。清单外的失败即红（须修复，不得加入清单）；清单内的用例意外通过也即红（提示从清单移除）。
         * 不得用 skip、exclude 或改名来绕过。
         */
        val KNOWN_STALE_VECTORS: Map<String, KnownStale> = mapOf(
            "G1-AL-5" to KnownStale(
                reason = "向量期望 nativeImportOpen=allowed；该命令已按 spec r2.3 §41 在 SDK（f4b10cb／chat 0.2.28）与 PWA（74c7e8f0）两端退役，" +
                    "NativeOpenVectorsTest（r2.5.19 59(5)）与 BridgeCommandTableTest:142 已固定此事实。SDK 不恢复该命令；向量待下版修正。",
                backlog = "下一版修正待办 A 组（补五百六十一）",
            ),
        )

        data class KnownStale(val reason: String, val backlog: String)
    }

    private fun sha256Hex(b: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }

    @Test
    fun vectorFileIsTheCanonicalOne() {
        assertEquals("b2434150f14e584a44bacb9c876746625200695f9b201e60d87ffed62be4af7e", sha256Hex(bytes))
    }

    @Test
    fun caseCountsMatchTheVector() {
        // Canonical spec pack (PWA fixture revision 74c7e8f0, consoleLog removed): 144 cases (G0 33, G1 108, G2 3); counts.g1Commands 67,
        // g1Init 10, shell-layer not gated 24, shell rejects 8.
        assertEquals(144, cases.length())
        val counts = v.getJSONObject("counts")
        assertEquals(144, counts.getInt("cases"))
        assertEquals(67, counts.getInt("g1Commands"))
        assertEquals(10, counts.getInt("g1Init"))
        assertEquals(24, counts.getInt("shellNotGatedCases"))
        assertEquals(8, counts.getInt("shellRejectCases"))
        var g0 = 0
        var g1 = 0
        for (i in 0 until cases.length()) if (cases.getJSONObject(i).getString("state") == "G0") g0++ else g1++
        assertEquals(33, g0)
        assertEquals(111, g1)
    }

    @Test
    fun everyCaseMatchesTheVector() {
        // 默认运行，读取仓库内副本 ../spec/gate-state-vectors.v2.json（sha 由 vectorFileIsTheCanonicalOne 钉死；GATE_STATE_VECTORS 仅作覆盖路径）。
        // 逐例收集失败，不在首个失败处中止；全部跑完后与 KNOWN_STALE_VECTORS 精确比对。
        val recordEoa = v.getString("recordEoa")
        val failures = LinkedHashMap<String, String>()
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val id = c.getString("id")
            try {
                checkCase(c, recordEoa)
            } catch (e: Throwable) {
                failures[id] = e.message ?: e.toString()
            }
        }
        assertFailuresAreTheKnownStale(failures)
    }

    private fun checkCase(c: JSONObject, recordEoa: String) {
        val id = c.getString("id")
        val command = c.getString("command")
        val expect = c.getJSONObject("expect")
        if (expect.has("forbiddenCodes")) {
            shellNotGatedCase(id, command, expect)
            return
        }
        // G0 has no record; G1 has the record and no session (sessionReady false).
        val state: NativeWalletVault.State =
            if (c.getString("state") == "G0") NativeWalletVault.State.NoKey else NativeWalletVault.State.Ready(recordEoa)
        // The case's own state: G2 cases (an initialised session) are ready; G0 and G1 are not.
        val gate = NoKeyGate.gateOf(state, sessionReady = c.getString("state") == "G2")
        val payload = c.optJSONObject("payload") ?: JSONObject()
        val payloadEoa = payload.optJSONObject("identity")?.optString("eoaAddress", "")?.ifEmpty { null }

        when {
            command == "walletStatus" -> assertEquals(
                id,
                expect.getString("status"),
                NoKeyGate.walletStatusFor(gate, state).getString("status"),
            )
            command == "passcodeStatus" -> assertEquals(
                id,
                expect.getBoolean("hasKey"),
                NoKeyGate.passcodeStatusFor(gate).getBoolean("hasKey"),
            )
            else -> {
                // 25.52CK.3 (r3ek): the inner layer answers unknown_command for these names, before the gate, in every state. A shell row's
                // expect is the outer layer's (no_key, not_ready), so for those rows only the inner answer is checked.
                // W2 to W4 and the W5 signMessage name are not bridge names (25.52DP.1, 25.52AR.3): unknown_command before the gate.
                val code = if (command == "clearIdentity" && gate != NoKeyGate.Gate.G2 && c.optBoolean("clearPending")) {
                    // 25.26.4c 第 3a 項, G0 plan B (item 3): `ok` here is the gate's pass, not the final answer. With clear_pending set the gate does
                    // not answer no_key / not_ready; the command goes on to the handler layer, which decides (G0 + Owned X answers clear_incomplete, see
                    // G0PlanBVectorsTest). The check runs the production gate step for each marker the case can stand for.
                    val g0 = c.getString("state") == "G0"
                    val current: String? = if (g0) null else recordEoa
                    val markers = if (g0) listOf(PendingOwner.NoAccount, PendingOwner.Owned(recordEoa)) else listOf(PendingOwner.Owned(recordEoa))
                    if (markers.all { clearGateStep(g2 = false, g0 = g0, owner = it, currentEoa = current) != ClearGateStep.GATE }) "ok"
                    else NoKeyGate.answerFor(command, gate)
                } else if (command in innerUnknown || NoKeyGate.route(command) == NoKeyGate.Route.UNKNOWN_NAME) {
                    assertFalse("$id: $command is not a bridge name", BridgeCommandTable.isRegistered(command))
                    BridgeCommandTable.UNKNOWN_COMMAND
                } else if (gate == NoKeyGate.Gate.G1 && command == "init") {
                    // Y.32 第 4 项, Y.29: the EOA check runs first; in G1 only, the nodes rule (InitNodesGate) decides on the payload and
                    // the Keychain roster (the case's keychainNodes). A refusal is the rule's code; otherwise the init succeeds.
                    val eoaAnswer = NoKeyGate.initAnswer(recordEoa, payloadEoa)
                    if (eoaAnswer != "ok") {
                        eoaAnswer
                    } else {
                        InitNodesGate.errorOf(InitNodesGate.verdict(payload) { if (c.optBoolean("keychainNodes", false)) 1 else 0 }) ?: "ok"
                    }
                } else if (gate == NoKeyGate.Gate.G2 && command == "init") {
                    // §25.52GJ: G2 init is the EOA check alone; the nodes rule (Y.29, G1 only) does not apply.
                    NoKeyGate.initAnswer(recordEoa, payloadEoa)
                } else {
                    NoKeyGate.answerFor(command, gate)
                }
                // The vector's `ok` is the G1 init success; `allowed` is the allowed-list answer.
                val expected = expect.getString("code")
                if (c.optBoolean("shell") && command in innerUnknown) {
                    assertEquals(id, BridgeCommandTable.UNKNOWN_COMMAND, code)
                } else {
                    assertEquals(id, expected, if (code == "init") "ok" else code)
                }
                assertEquals(id, command == "init", expect.getBoolean("payloadRead"))
            }
        }
    }

    /** 失败集必须恰好等于 KNOWN_STALE_VECTORS：清单外失败即红；清单内用例意外通过也红。 */
    private fun assertFailuresAreTheKnownStale(failures: Map<String, String>) {
        val stray = failures.keys - KNOWN_STALE_VECTORS.keys
        val healed = KNOWN_STALE_VECTORS.keys - failures.keys
        assertTrue(
            "清单外用例失败（须修复，不得加入清单）：" + stray.joinToString("; ") { "$it: ${failures[it]}" },
            stray.isEmpty(),
        )
        assertTrue("清单内用例意外通过，请从 KNOWN_STALE_VECTORS 移除：$healed", healed.isEmpty())
        assertEquals(KNOWN_STALE_VECTORS.keys.sorted(), failures.keys.sorted())
    }

    /**
     * 25.52BK.2: the action is not gated. The SDK does not register the name, so the answer is `unknown_command` (before the gate), which is not
     * one of the forbidden codes. The vector's `gateRefused` is false. The vector does not name a code, and the test does not require one.
     */
    private fun shellNotGatedCase(id: String, command: String, expect: JSONObject) {
        assertFalse("$id: the action is not gated", expect.getBoolean("gateRefused"))
        assertFalse("$id: the SDK does not register the shell-layer name $command", BridgeCommandTable.isRegistered(command))
        val answer = BridgeCommandTable.UNKNOWN_COMMAND
        val forbidden = expect.getJSONArray("forbiddenCodes")
        for (k in 0 until forbidden.length()) {
            assertTrue("$id: the answer $answer is not ${forbidden.getString(k)}", answer != forbidden.getString(k))
        }
    }

    @Test
    fun innerUnknownNamesAreNotBridgeNamesAndAnswerUnknownCommand() {
        // 25.52CK.3 (r3ek): the 21 names of innerUnknown are outside the SDK's bridge table, so the inner layer answers unknown_command before the
        // gate, in every state. The outer layer keeps its own answers (no_key, not_ready) for the shell rows.
        assertEquals(21, innerUnknown.size)
        for (name in innerUnknown) {
            assertFalse("$name is not a bridge name", BridgeCommandTable.isRegistered(name))
        }
    }

    @Test
    fun g1InitWithTheRecordsEoaIsTheOnlyOkAndOnlyAfterTheEoaCheck() {
        val recordEoa = v.getString("recordEoa")
        assertEquals("ok", NoKeyGate.initAnswer(recordEoa, recordEoa))
        assertEquals("address_mismatch", NoKeyGate.initAnswer(recordEoa, "0x2222222222222222222222222222222222222222"))
        assertEquals("address_mismatch", NoKeyGate.initAnswer(recordEoa, null))
    }
}
