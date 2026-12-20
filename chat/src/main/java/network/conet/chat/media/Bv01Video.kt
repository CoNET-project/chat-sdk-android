package network.conet.chat.media

import org.json.JSONObject

/** Colour conversion and scaling for the BV01 send path. Pure Kotlin, no platform classes. */
internal object VideoFrames {
    /** NV21 (Y plane, then interleaved VU) to I420 (Y, U, V planes), same size. Width and height must be even. */
    fun nv21ToI420(nv21: ByteArray, width: Int, height: Int): ByteArray {
        require(width > 0 && height > 0 && width % 2 == 0 && height % 2 == 0) { "size ${width}x$height" }
        val ySize = width * height
        val cSize = ySize / 4
        require(nv21.size >= ySize + 2 * cSize) { "nv21 too short" }
        val out = ByteArray(ySize + 2 * cSize)
        nv21.copyInto(out, 0, 0, ySize)
        var u = ySize            // I420: U plane first
        var v = ySize + cSize    // then V plane
        var i = ySize
        while (i < ySize + 2 * cSize) {
            out[v++] = nv21[i]       // V is stored first in NV21
            out[u++] = nv21[i + 1]
            i += 2
        }
        return out
    }

    /**
     * Target size for a long edge (iOS 134 BeamioVoiceBV01VideoSender.target): keeps the aspect ratio, rounds down to even numbers,
     * never upscales. Integer arithmetic, so a long edge of 640 on a 641-wide picture does not land on 639 by rounding.
     */
    fun target(srcWidth: Int, srcHeight: Int, edge: Int): Pair<Int, Int> {
        val long = maxOf(srcWidth, srcHeight)
        if (long <= edge) return even(srcWidth) to even(srcHeight)
        return even(srcWidth * edge / long) to even(srcHeight * edge / long)
    }

    private fun even(v: Int): Int = maxOf(2, v and 1.inv())

    /**
     * Bilinear scaling of an I420 frame (V3; replaces nearest neighbour). Luma and both chroma planes are sampled at
     * centre-aligned positions, so a 2:1 reduction of a ramp gives the midpoints. Sizes must be even.
     */
    fun scaleI420(src: ByteArray, sw: Int, sh: Int, dw: Int, dh: Int): ByteArray {
        if (sw == dw && sh == dh) return src
        val out = ByteArray(dw * dh + 2 * (dw / 2) * (dh / 2))
        val sy = sw * sh
        val sc = (sw / 2) * (sh / 2)
        val dy = dw * dh
        val dc = (dw / 2) * (dh / 2)
        scalePlane(src, 0, sw, sh, out, 0, dw, dh)
        scalePlane(src, sy, sw / 2, sh / 2, out, dy, dw / 2, dh / 2)
        scalePlane(src, sy + sc, sw / 2, sh / 2, out, dy + dc, dw / 2, dh / 2)
        return out
    }

    private fun scalePlane(src: ByteArray, sOff: Int, sw: Int, sh: Int, dst: ByteArray, dOff: Int, dw: Int, dh: Int) {
        val xi = IntArray(dw)
        val xj = IntArray(dw)
        val xw = IntArray(dw)
        axis(sw, dw, xi, xj, xw)
        val yi = IntArray(dh)
        val yj = IntArray(dh)
        val yw = IntArray(dh)
        axis(sh, dh, yi, yj, yw)
        for (y in 0 until dh) {
            val r0 = sOff + yi[y] * sw
            val r1 = sOff + yj[y] * sw
            val wy = yw[y]
            val rowBase = dOff + y * dw
            for (x in 0 until dw) {
                val a = src[r0 + xi[x]].toInt() and 0xFF
                val b = src[r0 + xj[x]].toInt() and 0xFF
                val c = src[r1 + xi[x]].toInt() and 0xFF
                val d = src[r1 + xj[x]].toInt() and 0xFF
                val wx = xw[x]
                val top = a * (256 - wx) + b * wx
                val bottom = c * (256 - wx) + d * wx
                dst[rowBase + x] = ((top * (256 - wy) + bottom * wy + 32768) shr 16).toByte()
            }
        }
    }

    /** Source index pair and 8-bit weight of the second sample for each destination index, centre-aligned. */
    private fun axis(src: Int, dst: Int, i0: IntArray, i1: IntArray, w: IntArray) {
        for (d in 0 until dst) {
            var num = (2 * d + 1) * src - dst
            if (num < 0) num = 0
            val i = num / (2 * dst)
            val frac = num - i * 2 * dst
            i0[d] = minOf(i, src - 1)
            i1[d] = minOf(i + 1, src - 1)
            w[d] = frac * 256 / (2 * dst)
        }
    }
}

/**
 * Send side (iOS 134 BeamioVoiceBV01VideoSender). Encodes one frame at a time at the current long-edge tier (640, 480, 320),
 * packetizes the whole frame and emits its packets together. Only an oversize keyframe (more than four fragments) lowers the
 * tier: the same keyframe is then encoded again at the smaller size inside the same call and sent as a keyframe. At the smallest
 * tier an oversize keyframe is dropped and the next frame is forced to be a keyframe. An oversize delta frame is dropped without
 * a tier change. Keyframes arrive on request through [requestKeyframe], limited to one per second.
 *
 * An encoder may return a frame late, so one call can yield no unit or several. One call passes at most [MAX_PACKETS_PER_SUBMIT] packets
 * to [onFrame]; further units wait, unnumbered, for the next call. A frame id is taken only when the unit is passed on, so a dropped
 * unit leaves no gap in the ids. After a drop only units from before it and then the next keyframe are sent, because the units in
 * between refer to the missing one.
 *
 * [reportBacklog] no longer changes the tier (the shell does not call it any more; iOS has no backlog downgrade).
 *
 * Runs on the caller's thread. It owns no audio resource and does not block the audio path.
 */
class Bv01VideoSender internal constructor(
    private val codec: Int,
    private val fps: Int,
    private val bitrateBps: Int,
    maxEdge: Int,
    private val encoderFactory: (mime: String, width: Int, height: Int, fps: Int, bitrateBps: Int) -> FrameEncoder,
    private val onFrame: (packets: List<ByteArray>, keyframe: Boolean, width: Int, height: Int) -> Unit,
    private val pliLimiter: PliRateLimiter = PliRateLimiter(),
) {
    /** Public entry point: the default MediaCodec encoder. Packets of one whole frame are passed to [onFrame] together. */
    constructor(
        codec: Int,
        fps: Int,
        bitrateBps: Int,
        maxEdge: Int,
        onFrame: (packets: List<ByteArray>, keyframe: Boolean, width: Int, height: Int) -> Unit,
    ) : this(codec, fps, bitrateBps, maxEdge, { mime, w, h, f, b -> VideoEncoder(mime, w, h, f, b) }, onFrame, PliRateLimiter())

    /** Control text that opens BV01 video for the peer (kind=2 payload, sent by the caller). */
    internal fun enableControl(callId: String, sessionId: String, from: String, atMs: Long): JSONObject =
        MediaControl.enable(callId, sessionId, from, atMs)

    /** Control text that closes BV01 video for the peer (kind=2 payload, sent by the caller). */
    internal fun disableControl(callId: String, sessionId: String, from: String, atMs: Long): JSONObject =
        MediaControl.disable(callId, sessionId, from, atMs)

    private var tier: Int = EDGES.indexOfFirst { it <= maxEdge }.let { if (it < 0) EDGES.lastIndex else it }
    private var encoder: FrameEncoder? = null
    private var encoderWidth: Int = -1
    private var encoderHeight: Int = -1
    private var frameId: Long = 0L
    private var forceNext: Boolean = true
    private var lastWidth: Int = 0
    private var lastHeight: Int = 0

    /** An encoded unit that passed the checks and has no frame id yet. All of them come from the current encoder. */
    private class Waiting(val unit: EncodedUnit, val captureMs: Long)

    private val waiting = ArrayDeque<Waiting>()
    private val clock = EncoderClock(fps)

    /** True from a new encoder or a dropped unit until the next usable keyframe. */
    private var needKeyframe: Boolean = true

    /** Size of the last frame sent (0 before the first one). */
    internal val width: Int get() = lastWidth
    internal val height: Int get() = lastHeight

    fun submitNv21(nv21: ByteArray, srcWidth: Int, srcHeight: Int, captureMs: Long) {
        submitI420(VideoFrames.nv21ToI420(nv21, srcWidth, srcHeight), srcWidth, srcHeight, captureMs)
    }

    internal fun submitI420(i420: ByteArray, srcWidth: Int, srcHeight: Int, captureMs: Long) {
        while (true) {
            val (w, h) = VideoFrames.target(srcWidth, srcHeight, EDGES[tier])
            val scaled = VideoFrames.scaleI420(i420, srcWidth, srcHeight, w, h)
            ensureEncoder(w, h)
            val units = encoder!!.encode(scaled, clock.next(captureMs), forceNext)
            forceNext = false
            if (units.none { admit(it) }) break
        }
        sendWaiting()
    }

    /** Former backlog trigger. Kept for the shell's call shape; it no longer changes the tier. */
    @Suppress("UNUSED_PARAMETER", "FunctionOnlyReturningConstant")
    fun reportBacklog() {
        // Intentionally a no-op since 0.2.55 (iOS 134 has no backlog downgrade; the shell no longer calls it).
    }

    /** PLI from the peer. Returns true when a keyframe was scheduled, false when rate-limited. */
    fun requestKeyframe(nowMs: Long): Boolean {
        if (!pliLimiter.allow(nowMs)) return false
        forceNext = true
        return true
    }

    fun release() {
        val old = encoder
        encoder = null
        encoderWidth = -1
        encoderHeight = -1
        waiting.clear()
        clock.reset()
        needKeyframe = true
        old?.release()
    }

    /**
     * Checks one encoder unit and puts it in line. Returns true when the caller must encode the same frame again at the next smaller
     * tier; the units after this one then belong to an encoder that is about to be replaced.
     */
    private fun admit(unit: EncodedUnit): Boolean {
        if (unit.keyframe) {
            // Nothing after a keyframe refers to the units before it.
            waiting.clear()
            // The SPS rule is H.264 only (K3): a VP8 keyframe carries no SPS and is not checked.
            if (codec == Bv01.CODEC_H264 && AnnexB.config(unit.annexB)?.profile != Bv01EncoderParams.AVC_PROFILE_BASELINE_IDC) {
                // iOS refuses an H.264 keyframe whose SPS is not Constrained Baseline (profile_idc 66) or has no SPS: it is not sent.
                dropped()
                return false
            }
        } else if (needKeyframe) {
            return false
        }
        if (fragments(unit) > Bv01.MAX_FRAG_CNT) {
            dropped()
            if (unit.keyframe && tier < EDGES.lastIndex) {
                tier++
                return true
            }
            // Smallest tier (keyframe) or an oversize delta frame: dropped, the tier stays.
            return false
        }
        needKeyframe = false
        waiting.addLast(Waiting(unit, clock.captureMsOf(unit.ptsUs)))
        return false
    }

    /** Numbers and passes on the units in line, in order, while their packets fit into this call. */
    private fun sendWaiting() {
        var room = MAX_PACKETS_PER_SUBMIT
        val w = encoderWidth
        val h = encoderHeight
        while (waiting.isNotEmpty() && fragments(waiting.first().unit) <= room) {
            val next = waiting.removeFirst()
            val keyframe = next.unit.keyframe
            val flags = if (keyframe) Bv01.FLAG_KEYFRAME or Bv01.FLAG_CONFIG else 0
            val packets = Bv01.packetize(codec, flags, w, h, frameId, next.captureMs, next.unit.annexB, Bv01.MAX_FRAG_CNT)!!
            room -= packets.size
            frameId = (frameId + 1) and 0xFFFFFFFFL
            lastWidth = w
            lastHeight = h
            onFrame(packets, keyframe, w, h)
        }
        while (waiting.size > MAX_WAITING_UNITS) {
            waiting.removeLast()
            dropped()
        }
    }

    /** A unit is lost before it got a frame id: the next frame is encoded as a keyframe, and later units wait for that keyframe. */
    private fun dropped() {
        forceNext = true
        needKeyframe = true
    }

    private fun fragments(unit: EncodedUnit): Int = (unit.annexB.size + Bv01.MAX_FRAG_PAYLOAD - 1) / Bv01.MAX_FRAG_PAYLOAD

    private fun ensureEncoder(w: Int, h: Int) {
        if (encoder != null && encoderWidth == w && encoderHeight == h) return
        release()
        encoder = encoderFactory(Bv01.mimeFor(codec)!!, w, h, fps, bitrateBps)
        encoderWidth = w
        encoderHeight = h
    }

    companion object {
        /** Long-edge ladder (iOS 134 edgeLadder): 640 by default, stepped down only after an oversize keyframe. */
        internal val EDGES: List<Int> = listOf(640, 480, 320)

        /** Packets one submit may pass on: the most one whole frame can need, and what the caller reserves per frame. */
        private const val MAX_PACKETS_PER_SUBMIT: Int = Bv01.MAX_FRAG_CNT

        /** Units that may wait for the next submit. */
        private const val MAX_WAITING_UNITS: Int = 2

        /**
         * Public constant kept unchanged for API compatibility. Since 0.2.55 the sizes follow the long-edge ladder [EDGES] with the
         * aspect ratio kept, so these fixed sizes are not used by the sender.
         */
        val TIERS: List<Pair<Int, Int>> = listOf(640 to 480, 480 to 360, 320 to 240)
    }
}

/** A decoded picture handed to the shell as ARGB pixels. */
class DecodedPicture(val argb: IntArray, val width: Int, val height: Int)

/** Result of offering a kind=1 payload to the receiver. */
enum class VideoAccept { PASSTHROUGH, CONSUMED, REJECTED }

/**
 * Receive side. Non-BV01 payloads return [VideoAccept.PASSTHROUGH] untouched so the caller keeps the old path.
 * BV01 payloads go through reassembly, then the decode gate, then the decoder. A gap or a refused frame asks for
 * a keyframe through [onPliNeeded], limited to one request per second.
 */
class Bv01VideoReceiver internal constructor(
    private val callId: String,
    private val decoderFactory: (mime: String, width: Int, height: Int) -> FrameDecoder,
    private val onPliNeeded: (nowMs: Long) -> Unit,
    private val pliLimiter: PliRateLimiter = PliRateLimiter(),
) {
    /**
     * Public entry point for one call. [onControl] receives the kind=2 PLI text to send. [onPicture] receives each decoded
     * picture as ARGB; the SDK owns the decoder output surface.
     */
    constructor(
        callId: String,
        sessionId: String,
        localEoa: String,
        onControl: (JSONObject) -> Unit,
        onPicture: (DecodedPicture) -> Unit,
    ) : this(
        callId = callId,
        decoderFactory = { mime, w, h -> VideoDecoder(mime, w, h) { argb, ww, hh -> onPicture(DecodedPicture(argb, ww, hh)) } },
        onPliNeeded = { now -> onControl(MediaControl.pli(callId, sessionId, localEoa, now)) },
    )

    private val reassembler = Bv01Reassembler()
    private val gate = Bv01DecodeGate()
    private var decoder: FrameDecoder? = null
    private var decoderKey: Triple<Int, Int, Int>? = null
    private var decoderConfig: AnnexB.Config? = null
    internal var framesDecoded: Int = 0
        private set
    internal var framesDropped: Int = 0
        private set

    fun accept(direction: String, nowMs: Long, data: ByteArray): VideoAccept {
        if (!startsWithMagic(data)) return VideoAccept.PASSTHROUGH
        val parsed = Bv01.parse(data)
        if (parsed is Bv01.Parsed.Reject) return VideoAccept.REJECTED
        val step = reassembler.offer(callId, direction, nowMs, (parsed as Bv01.Parsed.Ok).frame)
        handle(step, nowMs)
        return VideoAccept.CONSUMED
    }

    /** Advances timeouts. Call periodically from the caller's clock. */
    fun tick(nowMs: Long) {
        handle(reassembler.tick(nowMs), nowMs)
    }

    fun release() {
        val old = decoder
        decoder = null
        decoderKey = null
        decoderConfig = null
        gate.reset()
        // K6: a release that throws is not passed on to the caller.
        if (old != null) runCatching { old.release() }
    }

    private fun handle(step: Bv01Reassembler.Step, nowMs: Long) {
        if (step.gaps.isNotEmpty()) requestPli(nowMs)
        for (c in step.completed) {
            val keyframe = (c.flags and Bv01.FLAG_KEYFRAME) != 0
            // An H.264 keyframe without a complete SPS and PPS is not decoded: wait for the next keyframe and ask for one (K3: VP8 has no SPS).
            val config = if (keyframe && c.codec == Bv01.CODEC_H264) AnnexB.config(c.payload) else null
            if (keyframe && c.codec == Bv01.CODEC_H264 && config == null) {
                framesDropped++
                gate.reset()
                requestPli(nowMs)
                continue
            }
            if (!gate.admit(c.flags)) {
                framesDropped++
                requestPli(nowMs)
                continue
            }
            // K6: a decoder that throws (creation or decode) is a decode failure: it is released once and dropped, so the next
            // keyframe builds a new one. The exception does not leave the receive thread.
            val decoded = try {
                decoderFor(c.codec, c.width, c.height, config).decode(c.payload, c.captureMs * 1000L)
            } catch (e: Exception) {
                dropDecoder()
                false
            }
            if (decoded) {
                framesDecoded++
            } else {
                // Decode failure (V7): the following non-keyframes are not decoded; a keyframe resumes; ask for one now.
                framesDropped++
                gate.reset()
                requestPli(nowMs)
            }
        }
    }

    /** Rebuilds the decoder when the size changes or a keyframe brings a different SPS (profile, constraint, level). */
    private fun decoderFor(codec: Int, width: Int, height: Int, config: AnnexB.Config?): FrameDecoder {
        val key = Triple(codec, width, height)
        val configChanged = config != null && config != decoderConfig
        if (decoder == null || decoderKey != key || configChanged) {
            val old = decoder
            decoder = null
            decoderKey = null
            if (old != null) runCatching { old.release() }
            // A factory that throws leaves no decoder: the caller drops the frame and the next keyframe tries again.
            decoder = decoderFactory(Bv01.mimeFor(codec)!!, width, height)
            decoderKey = key
            decoderConfig = config ?: decoderConfig
        }
        return decoder!!
    }

    /** K6: forgets the current decoder and releases it once; a throwing release is not passed on. */
    private fun dropDecoder() {
        val old = decoder
        decoder = null
        decoderKey = null
        decoderConfig = null
        if (old != null) runCatching { old.release() }
    }

    private fun requestPli(nowMs: Long) {
        if (pliLimiter.allow(nowMs)) onPliNeeded(nowMs)
    }

    private fun startsWithMagic(data: ByteArray): Boolean =
        data.size >= 4 && data[0] == 0x42.toByte() && data[1] == 0x56.toByte() && data[2] == 0x30.toByte() && data[3] == 0x31.toByte()
}
