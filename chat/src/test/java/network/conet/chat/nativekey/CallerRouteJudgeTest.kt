package network.conet.chat.nativekey

import org.json.JSONArray
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * The route of an incoming call's judgement is the caller's own route on the chain: `searchKey(callerEoa)`, read at the block of the record
 * (`_pgpKeys`). The cases go through the production judgement closure ([CallKeyJudgeFlow.incomingWorkWith], the one the incoming entries build),
 * with a fake RPC. The route is never the configured endpoint.
 */
class CallerRouteJudgeTest {
    private val day = 86_400_000L
    private val now = System.currentTimeMillis()
    private val local = "0x" + "11".repeat(20)
    private val caller = "0x" + "ab12".repeat(10)
    private val fixture = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
    private val routeArmor = SubkeyFixture.build(listOf(SubSpec(2 * day)), now).armor
    private val recordId = fixture.subKeyIds[0]
    private val searchSelector = AddressPgpRead.selector("searchKey(address)")
    private val recordSelector = AddressPgpRead.selector(AddressPgpRead.SIG_PGP_KEYS)
    private lateinit var dir: File
    private val calls = mutableListOf<Pair<String, JSONArray>>()

    @Before fun setUp() {
        dir = Files.createTempDirectory("callkeys-route").toFile()
        calls.clear()
    }

    private fun store() = CallKeyStore(dir)

    /**
     * The chain for one call: the record of [fixture] (or none), and the caller's route, which is [route] (null: no route on the chain; a text that
     * is not an armor: an unreadable route). [searchFails] makes the route read fail alone. Every call is recorded in [calls].
     */
    private fun chain(record: Boolean = true, route: String? = routeArmor, searchFails: Boolean = false): AddressPgpRead.Rpc {
        val inner = ChainFixture.Endpoint(
            // No record has an empty key ID: a non-empty one with no record does not decode.
            record = if (record) ChainFixture.recordHex(ChainFixture.base64Of(fixture.armor), recordId) else ChainFixture.recordHex(null),
            backup = ChainFixture.backupHex(""),
            searchKey = if (route == null) ChainFixture.searchKeyHex("", "") else ChainFixture.searchKeyHex("0A1F020087998A06", route),
        )
        return AddressPgpRead.Rpc { method, params ->
            calls.add(method to params)
            val data = if (method == "eth_call") params.getJSONObject(0).getString("data") else ""
            if (searchFails && data.startsWith(searchSelector)) error("down")
            inner.call(method, params)
        }
    }

    private fun judge(rpc: AddressPgpRead.Rpc): CallerKeyJudge.Verdict =
        CallKeyJudgeFlow.incomingWorkWith(store(), caller, local, CallKeyStore.epochOf(local), rpcFor = { rpc })(11_000L, RoundGate({ true }))

    /** A route that is empty on the chain is unconfirmed, and nothing is written: the key is on the chain but the route is not. */
    @Test fun aKeyWithAnEmptyRouteIsUnconfirmedAndWritesNoPin() {
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, judge(chain(route = null)))
        assertTrue(store().read(local) is CallKeyStore.Read.Missing)
    }

    /** A key with a route on the chain passes the first contact, and the pin is written. */
    @Test fun aKeyWithARouteOnTheFirstContactPassesFirstContact() {
        assertEquals(CallerKeyJudge.Verdict.PASS_FIRST_CONTACT, judge(chain()))
        val pin = (store().read(local) as? CallKeyStore.Read.Ok)?.account?.contacts?.get(caller.lowercase())
        assertNotNull(pin)
        assertEquals("openpgp:${fixture.primaryFingerprint}", pin!!.fp)
    }

    /** No record is a deny even when the route is empty too: the record is checked first, and the route is not the reason. */
    @Test fun aMissingRecordIsDeniedWithAnEmptyRoute() {
        assertEquals(CallerKeyJudge.Verdict.DENY_MISMATCH, judge(chain(record = false, route = null)))
        assertTrue(store().read(local) is CallKeyStore.Read.Missing)
    }

    /** A failed route read is unconfirmed, and nothing is written. */
    @Test fun aFailedSearchKeyReadIsUnconfirmedAndWritesNothing() {
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, judge(chain(searchFails = true)))
        assertTrue(store().read(local) is CallKeyStore.Read.Missing)
    }

    /** A route that is not an armor cannot be read: unconfirmed, and nothing is written. */
    @Test fun anUnreadableRouteIsUnconfirmedAndWritesNothing() {
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, judge(chain(route = "not an armor")))
        assertTrue(store().read(local) is CallKeyStore.Read.Missing)
    }

    /**
     * The route is read for the caller's own address, and at the same block as the record: the tag of the route call is the tag of the record
     * call, and it is not `latest`.
     */
    @Test fun theRouteIsReadForTheCallerAtTheRecordsBlock() {
        judge(chain())
        val searches = calls.filter { it.first == "eth_call" && it.second.getJSONObject(0).getString("data").startsWith(searchSelector) }
        val records = calls.filter { it.first == "eth_call" && it.second.getJSONObject(0).getString("data").startsWith(recordSelector) }
        assertEquals(1, searches.size)
        assertEquals(1, records.size)
        val search = searches[0].second.getJSONObject(0)
        assertTrue(search.getString("data").endsWith(caller.removePrefix("0x").lowercase()))
        assertEquals(AddressPgpConfig.default.contract.lowercase(), search.getString("to").lowercase())
        assertEquals(records[0].second.get(1), searches[0].second.get(1))
        assertTrue(searches[0].second.get(1) != "latest")
    }
}
