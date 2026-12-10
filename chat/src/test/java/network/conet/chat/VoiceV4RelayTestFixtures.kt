package network.conet.chat

import org.json.JSONObject
import java.util.Base64
import network.conet.chat.nativekey.VoiceOfferDecrypt

/**
 * Installs the voice-v4 conformance export's synthetic infrastructure node table and
 * test-only mailbox key exclusion set for plain JVM unit tests that lack an Android Context.
 */
object VoiceV4RelayTestFixtures {
    private val loader = requireNotNull(VoiceV4RelayTestFixtures::class.java.classLoader)

    private fun readJson(relPath: String): JSONObject =
        JSONObject(requireNotNull(loader.getResourceAsStream("voice-v4/$relPath")).use { it.readBytes().toString(Charsets.UTF_8) })

    val nodes: List<BeamioChatPgpStore.SiNode> by lazy {
        val rows = readJson("vectors/wire/infra-node-table.json").getJSONArray("rows")
        (0 until rows.length()).map { i ->
            val r = rows.getJSONObject(i).getJSONObject("row")
            val armor = String(Base64.getDecoder().decode(r.getString("PGP")), Charsets.UTF_8)
            BeamioChatPgpStore.SiNode(
                ip = r.getString("ip_addr"),
                domain = r.getString("PGPKey"),
                region = r.getString("region"),
                armoredPublicKey = armor,
            )
        }
    }

    val mailboxKeyIds: Set<String> by lazy {
        val mb = readJson("fixtures/test-only-relay-pgp.json").getJSONArray("mailbox")
        (0 until mb.length()).map { mb.getJSONObject(it).getString("keyID").uppercase() }.toSet()
    }

    internal fun verifier(
        nodeRows: List<BeamioChatPgpStore.SiNode> = nodes,
        excludedMailboxKeyIds: Set<String> = mailboxKeyIds,
        refresh: () -> Unit = {},
    ): VoiceV4WireVerifier = VoiceV4WireVerifier(
        loadInfrastructureNodeRows = { nodeRows },
        refreshInfrastructureNodeRows = refresh,
        loadMailboxRouteKeyIds = { _, _ -> excludedMailboxKeyIds },
    )

    fun verifyOffer(offer: JSONObject, localEoa: String, nowMs: Long): String? =
        verifier().verifyOffer(offer, localEoa, nowMs)

    fun verifyAccept(offer: JSONObject, accept: JSONObject, localEoa: String, nowMs: Long): String? =
        verifier().verifyAccept(offer, accept, localEoa, nowMs)

    fun verifyReceivedAccept(
        retainedOffer: JSONObject,
        bridgeOffer: JSONObject,
        accept: JSONObject,
        callerEoa: String,
        nowMs: Long,
    ): String? = VoiceV4AcceptFactory.verifyReceived(retainedOffer, bridgeOffer, accept, callerEoa, nowMs, verifier())

    fun createAccept(
        offer: JSONObject,
        evPrepared: JSONObject,
        eVPrepared: JSONObject,
        evRelay: String,
        eVRelay: String,
        calleeEoa: String,
        nowMs: Long,
        notAfter: Long,
        maxBytes: Long,
        maxSeconds: Long,
        sign: (String) -> String?,
    ): JSONObject = VoiceV4AcceptFactory.create(
        offer, evPrepared, eVPrepared, evRelay, eVRelay, calleeEoa, nowMs,
        notAfter, maxBytes, maxSeconds, sign, verifier(),
    )

    fun openRelaySession(offer: JSONObject, accept: JSONObject, localEoa: String, nowMs: Long): VoiceV4RelaySession? =
        VoiceV4RelaySession.open(offer, accept, localEoa, nowMs, verifier())

    fun checkOutgoing(payload: String, localEoa: String, targetEoa: String, nowMs: Long): String? =
        VoiceV4OutgoingGuard.check(payload, localEoa, targetEoa, nowMs, verifier())

    fun verifyOfferDecrypt(result: VoiceOfferDecrypt.Result, localEoa: String, nowMs: Long): VoiceOfferDecrypt.V4Result =
        VoiceOfferDecrypt.verifyV4(result, localEoa, nowMs, verifier())

    fun matchesOutgoing(payload: JSONObject, retainedOffer: JSONObject, localEoa: String, nowMs: Long): Boolean =
        VoiceV4NativePayload.matchesOutgoing(payload, retainedOffer, localEoa, nowMs, verifier())

    fun matchesIncoming(payload: JSONObject, retainedOffer: JSONObject, localEoa: String, nowMs: Long): Boolean =
        VoiceV4NativePayload.matchesIncoming(payload, retainedOffer, localEoa, nowMs, verifier())
}
