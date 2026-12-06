package network.conet.chat.nativekey

import network.conet.chat.BridgeCommandTable
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * walletCredential on the window channel in the formal build (spec 25.52Y.38 第 2 项 (e); 25.52Y.44). The SDK does not declare
 * wallet.credential.v1, so every request with a valid reqId answers not_trusted, and the vault is not read. The phrase answer and its
 * unseal exist only in the QA build; their cases are kept on the qa branch (qa/sdk-android-hooks-20261205).
 */
class WalletCredentialBridgeTest {
    private fun request(extra: Map<String, Any> = emptyMap()): JSONObject {
        val b = JSONObject().put("type", "walletCredential").put("reqId", "w1")
        for ((k, v) in extra) b.put(k, v)
        return b
    }

    private fun errorOf(r: JSONObject) = r.getString("error")

    /** A well-formed request is not_trusted: an ack for this reqId, ok false, and no result. */
    @Test
    fun aWellFormedRequestIsNotTrustedInTheFormalBuild() {
        val r = WalletCredentialBridge.answer(request())
        assertEquals("not_trusted", errorOf(r))
        assertFalse(r.getBoolean("ok"))
        assertEquals("w1", r.getString("reqId"))
        assertFalse(r.has("result"))
    }

    /** The declaration answers before any check of the request: a key-named field or an extra name is still not_trusted. */
    @Test
    fun keyNamedAndExtraFieldsAreAnsweredNotTrustedWithoutCheck() {
        assertEquals("not_trusted", errorOf(WalletCredentialBridge.answer(request(mapOf("eoaPrivateKey" to "0x00")))))
        assertEquals("not_trusted", errorOf(WalletCredentialBridge.answer(request(mapOf("mnemonic" to "abandon")))))
        assertEquals("not_trusted", errorOf(WalletCredentialBridge.answer(request(mapOf("note" to "x")))))
        assertEquals("not_trusted", errorOf(WalletCredentialBridge.answer(request(mapOf("mode" to "unseal", "blob" to "00")))))
    }

    /** The reqId is checked first: a request without a valid reqId is bad_request, with a null echo. */
    @Test
    fun aRequestWithoutAValidReqIdIsBadRequest() {
        val noId = JSONObject().put("type", "walletCredential")
        val r = WalletCredentialBridge.answer(noId)
        assertEquals("bad_request", errorOf(r))
        assertTrue(r.isNull("reqId"))
        assertFalse(r.getBoolean("ok"))
    }

    /** The window route answers not_trusted before any account, migration or outcome read of the bridge. */
    @Test
    fun theWindowRouteAnswersNotTrustedWithoutReadingTheVault() {
        val bridge = ShellRecordBridge(
            account = { throw AssertionError("the vault must not be read for walletCredential") },
            migrating = { throw AssertionError("the vault must not be read for walletCredential") },
            outcome = { throw AssertionError("the vault must not be read for walletCredential") },
        )
        assertEquals("not_trusted", errorOf(bridge.handle(ShellOrigin.EMBEDDED_PAGE, request(), 64)))
    }

    /** The name is served on the window channel only, not on the chat channel. */
    @Test
    fun theNameIsOnTheWindowChannelOnly() {
        assertFalse(BridgeCommandTable.isRegistered("walletCredential"))
        assertTrue("walletCredential" in BridgeCommandTable.WINDOW_CHANNEL)
    }
}
