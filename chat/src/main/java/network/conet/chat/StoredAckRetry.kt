package network.conet.chat

import java.util.concurrent.Future

/**
 * Mailbox confirmation (`gossip_delivery_ack`) of stored inbound copies, per session (plan S1, reviews K2, K8).
 *
 * - [confirm] sends at most one confirmation per armorHash at a time: none while one is in flight or a retry is armed.
 * - A failed or unconfirmed answer arms exactly one retry for that armorHash, after [InboundAckBackoff.delayMs] for its failure count.
 * - [retryNow] (a listen handshake, a page re-attach) cancels the armed retries and sends them at once. It does not repeat one in flight,
 *   and a failed immediate attempt keeps the backoff level: the next retry waits as it would have.
 * - The timer does not send on its own thread: [onMain] carries the retry to the module's main thread first, then [confirm] runs there.
 * - [cancelAll] ends the tracker for good (session ended or replaced): armed retries are cancelled and nothing is sent after it.
 *
 * Threads: the state is guarded by one lock and no callback runs under it. [post] may answer on any thread.
 */
internal class StoredAckRetry(
    private val schedule: (delayMs: Long, task: Runnable) -> Future<*>,
    private val onMain: (Runnable) -> Unit,
    private val post: (armorHash: String, done: (confirmed: Boolean) -> Unit) -> Unit,
) {
    private val lock = Any()
    private val inFlight = HashSet<String>()
    private val armed = HashMap<String, Future<*>>()
    private val failures = HashMap<String, Int>()
    private val immediate = HashSet<String>()
    private var closed = false

    fun confirm(armorHash: String) = start(armorHash, viaNow = false)

    /** K8: a listen handshake or a page re-attach. Armed retries go now; the backoff level is kept. */
    fun retryNow() {
        val due = synchronized(lock) {
            if (closed) return
            val keys = armed.keys.toList()
            for (h in keys) armed.remove(h)?.cancel(false)
            keys
        }
        for (h in due) start(h, viaNow = true)
    }

    private fun start(armorHash: String, viaNow: Boolean) {
        synchronized(lock) {
            if (closed || armorHash in inFlight || armorHash in armed) return
            inFlight.add(armorHash)
            if (viaNow) immediate.add(armorHash)
        }
        post(armorHash) { confirmed -> onAnswer(armorHash, confirmed) }
    }

    private fun onAnswer(armorHash: String, confirmed: Boolean) {
        synchronized(lock) {
            inFlight.remove(armorHash)
            val viaNow = immediate.remove(armorHash)
            if (closed) return
            if (confirmed) {
                failures.remove(armorHash)
                return
            }
            if (armorHash in armed) return
            // An immediate attempt is not a step on the backoff: the level stays where the last scheduled failure left it.
            val level = if (viaNow) maxOf(failures[armorHash] ?: 0, 1) else (failures[armorHash] ?: 0) + 1
            if (!viaNow) failures[armorHash] = level
            val task = Runnable { onMain(Runnable { fire(armorHash) }) }
            armed[armorHash] = schedule(InboundAckBackoff.delayMs(level), task)
        }
    }

    private fun fire(armorHash: String) {
        synchronized(lock) {
            armed.remove(armorHash)
            if (closed) return
        }
        confirm(armorHash)
    }

    fun cancelAll() {
        synchronized(lock) {
            closed = true
            armed.values.forEach { it.cancel(false) }
            armed.clear()
            inFlight.clear()
            immediate.clear()
            failures.clear()
        }
    }
}
