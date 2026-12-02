package network.conet.chat.nativekey

import org.json.JSONArray
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * 0.2.34: the first identity and AutoRecovery read AddressPGP from ONE CoNET public endpoint (decision of 2026-12-02; the two-endpoint
 * agreement is no longer required). Only a successful read that says "no record" is absence. An empty answer, a null answer, a timeout, or a wrong
 * chain id is unknown, never absent, so the first identity retries and never generates over an unread chain.
 */
class SingleRpcReadTest {
    private val eoa = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"

    private fun word(v: Long): ByteArray = ByteArray(32).also { w ->
        for (i in 0 until 8) w[31 - i] = ((v shr (8 * i)) and 0xFF).toByte()
    }

    private fun string(s: String): ByteArray {
        val b = s.toByteArray(Charsets.UTF_8)
        return word(b.size.toLong()) + b + ByteArray((32 - b.size % 32) % 32)
    }

    private fun hex(b: ByteArray) = "0x" + b.joinToString("") { "%02x".format(it) }

    private fun recordHex(publicArmor: String?): String {
        val a = string("")
        val p = string(publicArmor ?: "")
        val c = string("")
        val head = word(128) + word(128L + a.size) + word(128L + a.size + p.size) + word(if (publicArmor != null) 1 else 0)
        return hex(head + a + p + c)
    }

    private fun backupHex(text: String): String = hex(word(32) + string(text))

    /** One endpoint. [record] and [backup] are the answers of the two calls; a null answer is a failed call (the RPC threw). */
    private class Endpoint(private val record: Any?, private val backup: Any?, private val block: String = "0x2a") : AddressPgpRead.Rpc {
        var calls = 0
        override fun call(method: String, params: JSONArray): Any? {
            calls++
            return when (method) {
                "eth_chainId" -> "0x36ca6"
                "eth_blockNumber" -> block
                "eth_call" -> {
                    val data = params.getJSONObject(0).getString("data").substring(0, 10)
                    val answer = if (data == AddressPgpRead.selector(AddressPgpRead.SIG_PGP_KEYS)) record else backup
                    answer ?: error("down")
                }
                else -> error("unexpected $method")
            }
        }
    }

    private val publicArmor: String by lazy { RecKeys.generate(eoa).publicArmor }

    @Test
    fun aConfirmedNoRecordIsAbsentAndOnlyOneEndpointIsAsked() {
        val ep = Endpoint(recordHex(null), backupHex(""))
        val urls = mutableListOf<String>()
        val chain = AddressPgpChain.readSingle(eoa, rpcFor = { e -> urls += e.url; ep })
        assertEquals("unregistered", FirstIdentityRule.chainOfRead(chain))
        assertTrue("a trusted no-record is absent", chain.registeredKey() is RegisteredKeyRead.Absent)
        assertEquals(listOf(AddressPgpConfig.default.endpoints[0].url), urls)
    }

    @Test
    fun aRegisteredRecordIsPresentFromTheSingleReadAndKeepsItsSource() {
        val chain = AddressPgpChain.readSingle(eoa, rpcFor = { Endpoint(recordHex(publicArmor), backupHex("")) })
        val present = chain.registeredKey() as RegisteredKeyRead.Present
        assertEquals(RegisteredPgpKey.Source.SINGLE, present.key.source)
        assertEquals("registered", FirstIdentityRule.chainOfRead(chain))
    }

    @Test
    fun anEmptyAnswerIsUnknownNeverAbsent() {
        val chain = AddressPgpChain.readSingle(eoa, rpcFor = { Endpoint("0x", backupHex("")) })
        assertEquals("unknown", FirstIdentityRule.chainOfRead(chain))
        assertTrue("an empty answer is not a confirmed absence", chain.registeredKey() is RegisteredKeyRead.Unknown)
    }

    @Test
    fun aNullAnswerIsUnknownNeverAbsent() {
        val chain = AddressPgpChain.readSingle(eoa, rpcFor = { Endpoint(null, backupHex("")) })
        assertEquals("unknown", FirstIdentityRule.chainOfRead(chain))
        assertTrue(chain.registeredKey() is RegisteredKeyRead.Unknown)
    }

    @Test
    fun aTimeoutIsUnknownNeverAbsent() {
        val timeout = object : AddressPgpRead.Rpc {
            override fun call(method: String, params: JSONArray): Any? = throw java.net.SocketTimeoutException("timeout")
        }
        val chain = AddressPgpChain.readSingle(eoa, rpcFor = { timeout })
        assertEquals("unknown", FirstIdentityRule.chainOfRead(chain))
        assertTrue(chain.registeredKey() is RegisteredKeyRead.Unknown)
    }

    @Test
    fun theFirstIdentityAndTheRecoveryUseTheSameNodeAsTheEvaluateRead() {
        // The node is the one pgpRestoreEvaluate reads (the primary of the default config) and the route check reads: one node for all of them.
        assertEquals("https://rpc1.conet.network", AddressPgpConfig.default.endpoints[0].url)
    }

    @Test
    fun theFirstIdentityReadsAreSingleInTheProductionSource() {
        val kpgp = File("src/main/java/network/conet/chat/nativekey/KpgpUpgrade.kt").readText(Charsets.UTF_8)
        val firstIdentity = kpgp.substringAfter("private fun firstIdentity(").substringBefore("private fun lockStateOf")
        assertTrue("the first identity reads the registry with one endpoint", firstIdentity.contains("readSingleTimed(eoa)"))
        assertTrue(!kpgp.substringAfter("private fun readSingleTimed").substringBefore("/** The decision").contains("readAgreed"))
        val recon = File("src/main/java/network/conet/chat/nativekey/RegistrationReadback.kt").readText(Charsets.UTF_8)
        assertTrue("the production identity read is single", recon.contains("AddressPgpChain.readSingle(a, rpcFor"))
        assertTrue(!recon.contains("AddressPgpChain.readAgreed("))
    }

    @Test
    fun theRecoveryGateAcceptsTheSingleReadSource() {
        val auto = File("src/main/java/network/conet/chat/nativekey/AutoRecovery.kt").readText(Charsets.UTF_8)
        assertTrue(auto.contains("setOf(RegisteredPgpKey.Source.AGREED, RegisteredPgpKey.Source.SINGLE)"))
    }
}
