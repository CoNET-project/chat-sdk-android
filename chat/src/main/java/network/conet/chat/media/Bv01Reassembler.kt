package network.conet.chat.media

/**
 * Reassembles BV01 fragments per (callId, direction, frameId), section 3A.2.
 *
 * - A group times out [timeoutMs] after its first fragment arrived; the frame is dropped and counts as one video gap.
 * - A duplicate fragment with identical bytes is idempotent. A different payload in an occupied slot, or a
 *   header that differs from the group's headerKey (codec, width, height, fragCnt, captureMs), drops the frameId.
 * - At most [keepLastIncomplete] incomplete frameIds are held; the oldest is evicted when a newer one arrives.
 * - Completed frames leave the table at once. flags is the OR of all fragments.
 *
 * Time comes from the caller, so the class holds no clock and is deterministic under test.
 */
internal class Bv01Reassembler(
    private val timeoutMs: Long = Bv01.REASSEMBLY_TIMEOUT_MS,
    private val keepLastIncomplete: Int = Bv01.KEEP_LAST_INCOMPLETE,
) {
    class Completed(
        val frameId: Long,
        val codec: Int,
        val flags: Int,
        val width: Int,
        val height: Int,
        val captureMs: Long,
        val payload: ByteArray,
    )

    class Gap(val frameId: Long, val reason: String, val detail: String? = null)

    class Step(val completed: List<Completed>, val gaps: List<Gap>)

    private data class Key(val callId: String, val direction: String, val frameId: Long)

    private data class HeaderKey(val codec: Int, val width: Int, val height: Int, val fragCnt: Int, val captureMs: Long)

    private class Group(val firstAt: Long, val header: HeaderKey, val slots: Array<ByteArray?>, var flags: Int)

    private val groups = LinkedHashMap<Key, Group>()
    private val dropped = LinkedHashSet<Key>()

    /** Offers one fragment that arrived at [atMs]. */
    fun offer(callId: String, direction: String, atMs: Long, frame: Bv01.Frame): Step {
        val gaps = ArrayList<Gap>()
        expire(atMs, gaps)
        val key = Key(callId, direction, frame.frameId)
        if (key in dropped) return Step(emptyList(), gaps)
        val header = HeaderKey(frame.codec, frame.width, frame.height, frame.fragCnt, frame.captureMs)
        var group = groups[key]
        if (group == null) {
            group = Group(atMs, header, arrayOfNulls(frame.fragCnt), 0)
            groups[key] = group
            evictOverflow(gaps)
        } else if (group.header != header) {
            return drop(key, "header_mismatch", gaps)
        }
        val slot = group.slots[frame.fragIdx]
        if (slot != null) {
            if (!slot.contentEquals(frame.fragData)) return drop(key, null, gaps)
        } else {
            group.slots[frame.fragIdx] = frame.fragData
        }
        group.flags = group.flags or frame.flags
        if (group.slots.all { it != null }) {
            groups.remove(key)
            val payload = ByteArray(group.slots.sumOf { it!!.size })
            var at = 0
            for (s in group.slots) {
                s!!.copyInto(payload, at)
                at += s.size
            }
            val done = Completed(
                frameId = key.frameId,
                codec = header.codec,
                flags = group.flags,
                width = header.width,
                height = header.height,
                captureMs = header.captureMs,
                payload = payload,
            )
            return Step(listOf(done), gaps)
        }
        return Step(emptyList(), gaps)
    }

    /** Advances the clock without a fragment, so stale groups time out. */
    fun tick(nowMs: Long): Step {
        val gaps = ArrayList<Gap>()
        expire(nowMs, gaps)
        return Step(emptyList(), gaps)
    }

    /** Incomplete frameIds still held, oldest first. */
    fun incompleteFrameIds(): List<Long> = groups.keys.map { it.frameId }

    private fun expire(nowMs: Long, gaps: MutableList<Gap>) {
        val it = groups.entries.iterator()
        while (it.hasNext()) {
            val e = it.next()
            if (nowMs - e.value.firstAt >= timeoutMs) {
                it.remove()
                gaps.add(Gap(e.key.frameId, "timeout_${timeoutMs}ms"))
            }
        }
    }

    private fun evictOverflow(gaps: MutableList<Gap>) {
        while (groups.size > keepLastIncomplete) {
            val oldest = groups.keys.first()
            groups.remove(oldest)
            gaps.add(Gap(oldest.frameId, "evicted_incomplete"))
        }
    }

    private fun drop(key: Key, detail: String?, gaps: MutableList<Gap>): Step {
        groups.remove(key)
        dropped.add(key)
        if (dropped.size > TOMBSTONES) dropped.remove(dropped.first())
        gaps.add(Gap(key.frameId, "conflict_drop", detail))
        return Step(emptyList(), gaps)
    }

    private companion object {
        const val TOMBSTONES = 64
    }
}

/**
 * Decoder gate (section 3A.2): a keyframe is decoded only when it is complete and carries config, and a
 * non-keyframe is decoded only after such a keyframe. Anything else is dropped until the next keyframe.
 */
internal class Bv01DecodeGate {
    private var haveReference = false

    fun admit(flags: Int): Boolean {
        val keyframe = (flags and Bv01.FLAG_KEYFRAME) != 0
        if (keyframe) {
            if ((flags and Bv01.FLAG_CONFIG) == 0) return false
            haveReference = true
            return true
        }
        return haveReference
    }

    fun reset() {
        haveReference = false
    }
}
