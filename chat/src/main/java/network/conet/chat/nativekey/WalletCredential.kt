package network.conet.chat.nativekey

import org.json.JSONObject

/**
 * The SDK side of the wallet answers (spec §25.52Y.38 第 3 项; §25.52Y.42 第 5 项, r3nu).
 *
 * `walletCredential` is refused in the formal build (`not_trusted`, see [WalletCredentialBridge]). Its phrase answer and the unseal path
 * are QA-only and are kept on the qa branch (qa/sdk-android-hooks-20261205). No private key is returned on any path.
 *
 * `walletEoaAddress` answers only the address, derived from the stored key, checked against the record (spec §25.52Y.42 第 5 项 (c)).
 */
object WalletCredential {
    const val NO_KEY = "no_key"
    const val UNAVAILABLE = "unavailable"

    sealed class Answer {
        /** The `result` of an ok ack. */
        class Ok(val result: JSONObject) : Answer()

        /** An error code. The caller answers `ok: false` with this code and does not fall back to another source. */
        class Refused(val code: String) : Answer()
    }

    /** `walletEoaAddress` for [gate]: the address only (G1 and G2, §25.52Y.42 第 5 項 (d)); G0 is `no_key`. */
    fun eoaAddress(vault: NativeWalletVault, gate: NoKeyGate.Gate): Answer {
        if (gate == NoKeyGate.Gate.G0) return Answer.Refused(NO_KEY)
        val state = vault.state()
        if (state !is NativeWalletVault.State.Ready) return Answer.Refused(UNAVAILABLE)
        val key = vault.unlock() ?: return Answer.Refused(UNAVAILABLE)
        try {
            if (WalletAddress.fromPrivateKey(key) != state.eoa) return Answer.Refused(UNAVAILABLE)
        } finally {
            key.fill(0)
        }
        return Answer.Ok(JSONObject().put("eoa", state.eoa))
    }
}

/**
 * The window-channel answer of `walletEoaAddress` (spec §25.52Y.42 第 5 项 (c), (d); r3ny 第 9 项). It is registered on the window
 * channel only, behind the same boundary as shellRecord: the source and the main frame are checked first, and a refused source is answered
 * origin_refused without the vault being read. The chat channel does not carry this name (its table is unchanged).
 */
internal object WalletEoaAddressBridge {
    const val NAME = "walletEoaAddress"

    /** The origin decision (spec r3ny 第 9 项 (a)): the allowed embedded origin, in the main frame. */
    fun originAllowed(sourceOrigin: String?, isMainFrame: Boolean): Boolean =
        isMainFrame && sourceOrigin == BeamioShellRecordImport.ALLOWED_ORIGIN

    /** The pure core. [current] is called only for an allowed origin and a well-formed request. */
    internal fun answer(
        originAllowed: Boolean,
        body: org.json.JSONObject,
        /** The account the two-state store names (store-primary rule): an answer, or null when the store holds none and the vault decides. */
        store: (() -> WalletCredential.Answer?)? = null,
        current: () -> Pair<NativeWalletVault, NoKeyGate.Gate>,
    ): org.json.JSONObject {
        if (!originAllowed) return originRefused(body)
        val rawId = body.opt("reqId")
        val echo: Any = if (ShellRecordPolicy.reqIdValid(rawId)) rawId!! else org.json.JSONObject.NULL
        if (!ShellRecordPolicy.reqIdValid(rawId)) return fail(echo, "bad_request")
        if (body.optString("type", "") != NAME) return fail(echo, "unknown_command")
        if (ShellRecordPolicy.keysOf(body).any { it != "type" && it != "reqId" }) return fail(echo, "bad_request")
        // The store first (store-primary rule, 2026-11-22). A store that cannot be answered is unknown: not_ready, never an exception.
        if (store != null) {
            val fromStore = try {
                store()
            } catch (_: Exception) {
                return fail(echo, "not_ready")
            }
            if (fromStore != null) {
                return when (fromStore) {
                    is WalletCredential.Answer.Ok -> org.json.JSONObject().put("type", "ack").put("reqId", echo).put("ok", true).put("result", fromStore.result)
                    is WalletCredential.Answer.Refused -> fail(echo, fromStore.code)
                }
            }
        }
        // An unreadable vault is unknown: not_ready, one ack for this reqId (25.52Y.84, Y.104 第 3 条), never an exception out of the bridge.
        val (vault, gate) = try {
            current()
        } catch (_: Exception) {
            return fail(echo, "not_ready")
        }
        val a = try {
            WalletCredential.eoaAddress(vault, gate)
        } catch (_: Exception) {
            return fail(echo, "not_ready")
        }
        return when (a) {
            is WalletCredential.Answer.Ok ->
                org.json.JSONObject().put("type", "ack").put("reqId", echo).put("ok", true).put("result", a.result)
            is WalletCredential.Answer.Refused -> fail(echo, a.code)
        }
    }

    private fun fail(echo: Any, code: String): org.json.JSONObject =
        org.json.JSONObject().put("type", "ack").put("reqId", echo).put("ok", false).put("error", code)
}

/**
 * The window-channel `walletCredential` in the formal build (spec 25.52Y.38 第 2 项 (e); 25.52Y.44). The SDK does not declare
 * wallet.credential.v1, so a request with a valid reqId answers `not_trusted`. Nothing else is read: no key name, no shape and no vault.
 * The phrase answer and its unseal exist only in the QA build (qa branch qa/sdk-android-hooks-20261205).
 */
internal object WalletCredentialBridge {
    const val NAME = "walletCredential"
    const val NOT_TRUSTED = "not_trusted"

    /** The formal answer. It takes no vault, so the vault is not read on any path. */
    fun answer(body: JSONObject): JSONObject {
        val rawId = body.opt("reqId")
        val echo: Any = if (ShellRecordPolicy.reqIdValid(rawId)) rawId!! else JSONObject.NULL
        if (!ShellRecordPolicy.reqIdValid(rawId)) return fail(echo, "bad_request")
        return fail(echo, NOT_TRUSTED)
    }

    private fun fail(echo: Any, code: String): JSONObject =
        JSONObject().put("type", "ack").put("reqId", echo).put("ok", false).put("error", code)
}
