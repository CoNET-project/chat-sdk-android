package network.conet.chat.nativekey

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Runs every `init` case of the gate-state vector file through the rules the module applies (spec §25.52Y.29,
 * §25.52Y.32, §25.52GJ): the EOA check first (NoKeyGate.initAnswer), then, in G1 only, the nodes verdict (InitNodesGate).
 * The Keychain roster is the case's `keychainNodes` field.
 * It runs by default against ../spec/gate-state-vectors.v2.json (sha256 b2434150…, pinned in GateStateVectorsTest); GATE_STATE_VECTORS only overrides the path.
 * The v1 file (83ae0be1...) is superseded and is not used here.
 */
class InitVectorsTest {
    private val envFile = System.getenv("GATE_STATE_VECTORS")
    private val file = File(envFile ?: "../spec/gate-state-vectors.v2.json")
    private val root = JSONObject(file.readText(Charsets.UTF_8))
    private val cases = root.getJSONArray("cases")

    @Test
    fun everyInitCaseMatchesTheVector() {
        val recordEoa = root.getString("recordEoa")
        val failures = LinkedHashMap<String, String>()
        val initIds = mutableSetOf<String>()
        var ran = 0
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            if (c.getString("command") != "init") continue
            val id = c.getString("id")
            initIds += id
            ran++
            try {
                val state = c.getString("state")
                val payload = c.getJSONObject("payload")
                val expected = c.getJSONObject("expect").getString("code")
                val payloadEoa = payload.optJSONObject("identity")?.optString("eoaAddress", "").orEmpty()
                val eoaAnswer = NoKeyGate.initAnswer(recordEoa, payloadEoa)
                val actual = when {
                    eoaAnswer != "ok" -> "address_mismatch"
                    state == "G1" -> {
                        val stored = if (c.optBoolean("keychainNodes", false)) 1 else 0
                        InitNodesGate.errorOf(InitNodesGate.verdict(payload) { stored }) ?: "ok"
                    }
                    else -> "ok" // G2: the nodes rule does not apply (§25.52GJ; G2-INIT-MATCH has no nodes key and expects ok)
                }
                assertEquals(id, expected, actual)
            } catch (e: Throwable) {
                failures[id] = e.message ?: e.toString()
            }
        }
        // 失败集必须与 KNOWN_STALE_VECTORS 中属于 init 的用例精确一致（当前为空，即 init 全部通过）。
        val expectedFailures = GateStateVectorsTest.KNOWN_STALE_VECTORS.keys.filter { it in initIds }.sorted()
        assertTrue("init 失败集须与已知陈旧向量清单一致；实际失败：$failures", failures.keys.sorted() == expectedFailures)
        assertEquals("init cases run", 13, ran) // 10 G1-INIT + 3 G2-INIT in the 144-case file
    }
}
