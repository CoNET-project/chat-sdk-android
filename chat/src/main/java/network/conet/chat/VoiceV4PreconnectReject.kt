package network.conet.chat

import android.content.Context
import network.conet.chat.nativekey.AccountPointerEvents
import network.conet.chat.nativekey.AddressPgpChain
import network.conet.chat.nativekey.AddressPgpConfig
import network.conet.chat.nativekey.AddressPgpRead
import network.conet.chat.nativekey.CallKeyJudgeFlow
import network.conet.chat.nativekey.CallKeyStore
import network.conet.chat.nativekey.CallerKeyJudge
import network.conet.chat.nativekey.GuardFailureLog
import network.conet.chat.nativekey.RegisteredKeyRead
import network.conet.chat.nativekey.RegistryEndpoint
import org.json.JSONObject
import java.io.File
import java.util.concurrent.ExecutorService
import java.util.concurrent.atomic.AtomicBoolean

/**
 * The reject of a call the device refuses before it is connected (`voice_call_reject_v1`), prepared by the SDK for the host to send.
 * [text] is the OpenPGP armor of the reject to the caller's channel key. [callerUserPgp] and [callerRoute] are the caller's chain records,
 * read for the same judgement. Nothing here holds or returns a private key.
 */
data class VoiceV4PreparedReject(
    val text: String,
    val localEoa: String,
    val callerUserPgp: String,
    val callerRoute: String,
)

/**
 * Prepares the reject of an incoming call before it is connected. The host sends [VoiceV4PreparedReject.text]; the SDK does not send.
 * `reason` is `declined` or `busy`. Any other value prepares nothing: a ring timeout is not a reject and is never passed here.
 *
 * This is an extension of [BeamioConetChatModule] in its own file, so the module file is not changed. The account is the native account
 * pointer ([AccountPointerEvents.ownerEoa]); no account answers null. The chain reads run off the main thread. [done] is called once, on the
 * main thread, with null when any check does not pass or the preparation fails.
 */
fun BeamioConetChatModule.voiceV4PreparePreconnectReject(
    context: Context,
    offer: JSONObject,
    reason: String,
    done: (VoiceV4PreparedReject?) -> Unit,
) {
    val localEoa = AccountPointerEvents.ownerEoa()
    val deps = VoiceV4PreconnectReject.productionDeps(context)
    VoiceV4PreconnectReject.submit(deps, localEoa, offer, reason, System.currentTimeMillis()) { prepared ->
        MainPoster.post { done(prepared) }
    }
}

/**
 * The preparation behind [voiceV4PreparePreconnectReject]: the checks in order, the caller's judgement, and the armoring. Internal, so the
 * tests reach it with fakes for the chain, the store and the OpenPGP host.
 */
internal object VoiceV4PreconnectReject {
    private const val TYPE = "voice_call_reject_v1"
    private const val PROTO = 4
    private const val CACHE_MAX = 256
    private val REASONS = setOf("declined", "busy")
    private val EOA = Regex("^0x[0-9a-f]{40}$")
    /** The form of a primary fingerprint in a pin, as [CallerKeyJudge] writes it. */
    private const val PIN_SCHEME = "openpgp:"

    /**
     * The judging thread of the call-key flow. The reject judges its caller on the same single thread as the incoming judgements, so the
     * read-modify-write of one account's pins never runs in two threads at once. It has no pool of its own.
     */
    internal val worker: ExecutorService get() = CallKeyJudgeFlow.shared.worker

    private val sharedCache = JudgeCache()

    /**
     * The judgement of one caller for one call: the verdict, and for a pass the record and the route read at the record's block, and the
     * primary fingerprint ([pinFp]) the pass rests on. A later request reuses a pass only while the caller's pin still names [pinFp].
     */
    internal class Judged(
        val local: String,
        val from: String,
        val sessionId: String,
        val expiresAt: Long,
        val verdict: CallerKeyJudge.Verdict,
        val userPgp: String?,
        val route: String?,
        val pinFp: String?,
    )

    /** The judgements of this process, by callId, kept until the offer expires (memory only; nothing is written). */
    internal class JudgeCache {
        private val lock = Any()
        private val byCall = LinkedHashMap<String, Judged>()

        fun get(callId: String, nowMs: Long): Judged? {
            synchronized(lock) {
                val hit = byCall[callId] ?: return null
                if (nowMs > hit.expiresAt) {
                    byCall.remove(callId)
                    return null
                }
                return hit
            }
        }

        fun put(callId: String, judged: Judged) {
            synchronized(lock) {
                byCall.remove(callId)
                byCall[callId] = judged
                while (byCall.size > CACHE_MAX) byCall.remove(byCall.keys.first())
            }
        }

        fun drop(callId: String) {
            synchronized(lock) { byCall.remove(callId) }
        }
    }

    /**
     * The seams of one preparation: the call-key store, the chain configuration and transport of the judgement, the epoch of an account, the
     * OpenPGP armoring (called on the main thread in production), and the judgement cache.
     */
    internal class Deps(
        val store: CallKeyStore,
        val config: AddressPgpConfig,
        val rpcFor: (RegistryEndpoint) -> AddressPgpRead.Rpc,
        val epochOf: (String) -> Long,
        val encrypt: (text: String, publicArmor: String, done: (Result<String>) -> Unit) -> Unit,
        val cache: JudgeCache,
    )

    /** The device's own seams: the call-key store under the no-backup directory, the production chain, and the shared OpenPGP host. */
    internal fun productionDeps(context: Context): Deps = Deps(
        store = CallKeyStore(File(context.noBackupFilesDir, CallKeyStore.DIRECTORY)),
        config = AddressPgpConfig.judgement,
        rpcFor = { ep: RegistryEndpoint -> AddressPgpRead.HttpRpc(ep.url, ep.timeoutMs) },
        epochOf = { eoa: String -> CallKeyStore.epochOf(eoa) },
        encrypt = { text: String, armor: String, done: (Result<String>) -> Unit ->
            MainPoster.post { BeamioOpenPgpHost.shared(context).encryptLiteral(text, armor, done) }
        },
        cache = sharedCache,
    )

    /**
     * The checks in order: the account; the offer (verified, addressed to the account, not expired); the reason; the caller's judgement; the
     * reject's shape; the armoring. A failure answers null and nothing is armored. [done] is called exactly once.
     */
    internal fun prepare(
        deps: Deps,
        localEoa: String?,
        offer: JSONObject,
        reason: String,
        nowMs: Long,
        done: (VoiceV4PreparedReject?) -> Unit,
    ) {
        val local = localEoa?.takeIf { it.isNotEmpty() } ?: return done(null)
        if (reason !in REASONS) return done(null)
        // Offer must verify on wire. A relay-key failure still prepares the sealed reject (A1-1 declined / busy).
        val offerFail = VoiceV4Wire.verifyOffer(offer, local, nowMs)
        if (offerFail != null && offerFail != VoiceV4Wire.RELAY_KEY_CHECK_FAILED) return done(null)
        val judged = judge(deps, local, offer, nowMs) ?: return done(null)
        val userPgp = judged.userPgp ?: return done(null)
        val route = judged.route ?: return done(null)
        val channel = offer.optJSONObject("cv")?.optString("tempPgpArmor").orEmpty()
        if (!channel.contains("BEGIN PGP PUBLIC KEY")) return done(null)
        val plain = JSONObject()
            .put("type", TYPE)
            .put("proto", PROTO)
            .put("callId", offer.optString("callId"))
            .put("sessionId", offer.optString("sessionId"))
            .put("from", local)
            .put("to", judged.from)
            .put("createdAt", nowMs)
            .put("expiresAt", offer.optLong("expiresAt"))
            .put("timestamp", nowMs)
            .put("reason", reason)
        if (!VoiceV4PreconnectGuard.valid(plain, local, judged.from, nowMs)) return done(null)
        deps.encrypt(plain.toString(), channel) { result ->
            val armor = result.getOrNull()?.takeIf { it.contains("BEGIN PGP MESSAGE") }
            done(armor?.let { VoiceV4PreparedReject(it, local, userPgp, route) })
        }
    }

    /**
     * [prepare] on the judging thread, behind a guard. A failure (any [Exception]) is logged by its class name only and answers null, the failure
     * value of the entry; nothing is sent, so the caller's ring timeout ends the call. [Error]s are not caught. [done] is called at most once.
     */
    internal fun submit(
        deps: Deps,
        localEoa: String?,
        offer: JSONObject,
        reason: String,
        nowMs: Long,
        done: (VoiceV4PreparedReject?) -> Unit,
    ) {
        worker.execute {
            val once = AtomicBoolean(false)
            val answer: (VoiceV4PreparedReject?) -> Unit = { if (once.compareAndSet(false, true)) done(it) }
            try {
                prepare(deps, localEoa, offer, reason, nowMs, answer)
            } catch (e: Exception) {
                GuardFailureLog.warn("preconnect reject failed", e)
                answer(null)
            }
        }
    }

    /**
     * The caller's judgement of this call. A pass returns the record's armor and the caller's route, both read at the record's block, so they
     * come from the same record the judgement used. Cached by callId; a cached verdict is reused only for the same account, caller and session.
     * A cached pass also holds only while the caller's pin still names the key it was judged on: once the pin names another key, or none
     * (fail closed), the entry is dropped and nothing is prepared. A pass whose pin could not be written therefore prepares nothing later.
     */
    private fun judge(deps: Deps, local: String, offer: JSONObject, nowMs: Long): Judged? {
        val callId = offer.optString("callId")
        val from = offer.optString("from")
        val sessionId = offer.optString("sessionId")
        deps.cache.get(callId, nowMs)?.let { hit ->
            if (hit.local == local && hit.from == from && hit.sessionId == sessionId) {
                if (!hit.verdict.passed) return null
                if (pinOf(deps, local, from) != hit.pinFp) {
                    deps.cache.drop(callId)
                    return null
                }
                return hit
            }
        }
        if (!EOA.matches(from)) return null
        var chain: AddressPgpChain? = null
        var routeOk: BeamioOwnRouteCheck.ChainRoute.Ok? = null
        val verdict = CallerKeyJudge.judge(
            from, local, nowMs, deps.store,
            config = deps.config,
            rpcFor = deps.rpcFor,
            epoch = deps.epochOf(local),
            afterRead = { read ->
                chain = read
                read
            },
            // A reject is a hang-up class read: one quick attempt per endpoint, no waiting (plan 2.1).
            quick = true,
            routeSink = { routeOk = it },
        )
        // An unconfirmed verdict is never cached (r2 §5.1): the next preparation judges again.
        if (verdict == CallerKeyJudge.Verdict.UNCONFIRMED) return null
        val expiresAt = offer.optLong("expiresAt")
        if (!verdict.passed) {
            deps.cache.put(callId, Judged(local, from, sessionId, expiresAt, verdict, null, null, null))
            return null
        }
        val read = chain ?: return null
        val key = (read.registeredKey() as? RegisteredKeyRead.Present)?.key ?: return null
        val route = routeOk?.routeArmor ?: return null
        val judged = Judged(local, from, sessionId, expiresAt, verdict, key.publicArmor, route, PIN_SCHEME + key.fingerprint.lowercase())
        deps.cache.put(callId, judged)
        return judged
    }

    /** The fingerprint the local account pins for [caller] now; null when there is no pin or the store cannot be read. */
    private fun pinOf(deps: Deps, local: String, caller: String): String? {
        val account = (deps.store.read(local) as? CallKeyStore.Read.Ok)?.account ?: return null
        return account.contacts[caller.lowercase()]?.fp
    }
}
