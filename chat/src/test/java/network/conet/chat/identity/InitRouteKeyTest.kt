package network.conet.chat.identity

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Since J587 the contract does not check the route public key of `init` (r3aj, §25.30.2, §25.48.10 describe the earlier rule): an omitted,
 * empty or non-armor value under either name is accepted and never answers bad_identity. A private armor is still refused as key material
 * (key_over_bridge_refused), and provisionIdentity keeps its route check.
 */
class InitRouteKeyTest {
    private val eoa = "0x9858effd232b4033e47d90003d41ec34ecaeda94"
    private val route = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic-route-public-only\n-----END PGP PUBLIC KEY BLOCK-----"

    /** An init payload whose `identity` carries [extra] next to the EOA. */
    private fun init(vararg extra: Pair<String, Any>): JSONObject {
        val id = JSONObject().put("eoa", eoa)
        for ((k, v) in extra) id.put(k, v)
        return JSONObject().put("identity", id)
    }

    private fun initVerdict(payload: JSONObject) = IdentityProvisionContract.validate(IdentityProvisionContract.Command.INIT, payload)

    private fun assertRejected(payload: JSONObject, error: String) {
        val r = initVerdict(payload)
        assertTrue("expected a rejection, got $r", r is IdentityProvisionContract.Result.Reject)
        assertEquals(error, (r as IdentityProvisionContract.Result.Reject).error)
    }

    // 冷启动唯一变量第 9 条 (1)(2): init does not read the request's account, so an accepted init carries no EOA (Accept("")); the session
    // account is the one the phrase derives (decided by the caller). The payload's eoa is not compared, in either direction.

    @Test
    fun anInitWithoutTheRouteKeyIsAccepted() {
        val r = initVerdict(init())
        assertEquals(IdentityProvisionContract.Result.Accept(""), r)
    }

    @Test
    fun anInitWithTheRouteKeyAsPublicArmorIsAccepted() {
        val r = initVerdict(init("ownRouteArmoredPublicKey" to route))
        assertEquals(IdentityProvisionContract.Result.Accept(""), r)
    }

    @Test
    fun anEmptyRouteKeyInInitIsAcceptedNotBadIdentity() {
        assertEquals(IdentityProvisionContract.Result.Accept(""), initVerdict(init("ownRouteArmoredPublicKey" to "")))
    }

    @Test
    fun aRouteKeyThatIsNotArmorInInitIsAcceptedNotBadIdentity() {
        assertEquals(
            IdentityProvisionContract.Result.Accept(""),
            initVerdict(init("ownRouteArmoredPublicKey" to "synthetic-route-public-0001")),
        )
    }

    @Test
    fun aRouteKeyThatIsPrivateArmorIsRefusedAsKeyMaterial() {
        val privateArmor = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nx\n-----END PGP PRIVATE KEY BLOCK-----"
        assertRejected(init("ownRouteArmoredPublicKey" to privateArmor), "key_over_bridge_refused")
    }

    @Test
    fun theLegacyRouteAliasIsNotCheckedInInit() {
        assertEquals(IdentityProvisionContract.Result.Accept(""), initVerdict(init("routePublicKeyArmored" to "")))
        assertEquals(IdentityProvisionContract.Result.Accept(""), initVerdict(init("routePublicKeyArmored" to route)))
    }

    @Test
    fun aProvisionIdentityWithoutTheRouteKeyIsAccepted() {
        val flat = JSONObject().put("eoa", eoa)
        val r = IdentityProvisionContract.validate(IdentityProvisionContract.Command.PROVISION_IDENTITY, flat)
        assertEquals(IdentityProvisionContract.Result.Accept(eoa), r)
    }
}
