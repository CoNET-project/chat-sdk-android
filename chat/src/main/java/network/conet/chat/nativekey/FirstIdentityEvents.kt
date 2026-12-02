package network.conet.chat.nativekey

import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap

/** One status of the first identity: a state, and optionally a reason, an attempt and a retry delay. */
internal class FirstIdentityStatus(val state: String, val reason: String? = null, val attempt: Int? = null, val retryAfterMs: Long? = null)

/**
 * The `firstIdentityStatus` event (SDK to page): `{type, state, reason?, attempt?, retryAfterMs?}`, those keys only. State is one of registering, registered,
 * retry_later, identity_pending, failed. No key, armor, fingerprint, signature, tag or password is ever in it.
 *
 * 0.2.34: sent in every build (no switch) and declared with the capability `identity.first.status.v1` in the formal hello. A terminal state
 * (registered, failed) is not overwritten later in the same process. The bounds on when retry_later and identity_pending are sent are in
 * [FirstIdentityCoordinator] (the silence bound, the two retries, the debounce).
 */
internal object FirstIdentityEvents {
    const val TYPE = "firstIdentityStatus"
    const val CAPABILITY = "identity.first.status.v1"

    val STATES: Set<String> = setOf("registering", "registered", "retry_later", "identity_pending", "failed")

    /**
     * The reasons the text lists; any other value is not sent. 0.2.34 adds: local_key_missing (no usable local key, the chain is not yet read),
     * local_key_unreadable (the local key slot cannot be read yet), recovery_required (the chain holds a registration that is not recovered yet),
     * awaiting_unlock (the passcode is not provided), rotated (a registration was replaced by a new key).
     */
    val REASONS: Set<String> = setOf(
        "no_record_confirmed", "read_unavailable", "submit_5xx", "submit_4xx", "conflict_other_key", "readback_timeout",
        "local_key_missing", "local_key_unreadable", "recovery_required", "awaiting_unlock", "rotated",
    )

    /** The sink the module installs (its event channel). Null until installed. */
    @Volatile
    internal var sink: ((JSONObject) -> Unit)? = null
        set(value) {
            field = value
            if (value != null) replay(value)
        }

    /** The account of the live page session; null means the page has no account to receive an identity event yet. */
    @Volatile internal var activeAccount: (() -> String?)? = null

    private val terminal: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val pending = LinkedHashMap<String, FirstIdentityStatus>()
    private val monitor = Any()

    internal fun installSink(value: (JSONObject) -> Unit) { sink = value }
    internal fun flush() { sink?.let { replay(it) } }

    private fun replay(out: (JSONObject) -> Unit) = synchronized(monitor) {
        for ((account, status) in pending.toMap()) {
            val selected = activeAccount?.let { runCatching { it()?.lowercase() }.getOrNull() }
            if (activeAccount != null && selected != account) continue
            if (runCatching { out(body(status)) }.isSuccess) {
                pending.remove(account)
                if (status.state == "registered" || status.state == "failed") terminal.add(account)
            }
        }
    }

    /** The event body of [status]: the whitelist keys only. */
    fun body(status: FirstIdentityStatus): JSONObject {
        val out = JSONObject().put("type", TYPE).put("state", status.state)
        status.reason?.takeIf { it in REASONS }?.let { out.put("reason", it) }
        status.attempt?.takeIf { it >= 1 }?.let { out.put("attempt", it) }
        if (status.state == "retry_later") status.retryAfterMs?.takeIf { it >= 0 }?.let { out.put("retryAfterMs", it) }
        return out
    }

    /** Sends [status] for [account] (the account only keys the terminal latch; it is never sent). */
    fun emit(account: String, status: FirstIdentityStatus) {
        if (status.state !in STATES) return
        val key = account.lowercase()
        synchronized(monitor) {
            if (key in terminal && status.state == "registering") terminal.remove(key)
            if (pending[key]?.state in setOf("registered", "failed") && status.state == "registering") pending.remove(key)
            if (key in terminal || pending[key]?.state in setOf("registered", "failed")) return
            val selected = activeAccount?.let { runCatching { it()?.lowercase() }.getOrNull() }
            val out = sink
            if (out == null || (activeAccount != null && selected != key) || runCatching { out(body(status)) }.isFailure) {
                pending[key] = status
            } else if (status.state == "registered" || status.state == "failed") {
                terminal.add(key)
            }
        }
    }

    internal fun resetForTests() {
        synchronized(monitor) {
            terminal.clear()
            pending.clear()
            activeAccount = null
        }
    }
}
