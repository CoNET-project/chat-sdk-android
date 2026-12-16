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

    /** Nearest-neighbour scaling of an I420 frame. Sizes must be even. */
    fun scaleI420(src: ByteArray, sw: Int, sh: Int, dw: Int, dh: Int): ByteArray {
        if (sw == dw && sh == dh) return src
        val out = ByteArray(dw * dh + 2 * (dw / 2) * (dh / 2))
        val sy = sw * sh
        val sc = (sw / 2) * (sh / 2)
        val dy = dw * dh
        val dc = (dw / 2) * (dh / 2)
        for (row in 0 until dh) {
            val srow = row * sh / dh
            for (col in 0 until dw) out[row * dw + col] = src[srow * sw + col * sw / dw]
        }
        for (plane in 0..1) {
            val sBase = sy + plane * sc
            val dBase = dy + plane * dc
            for (row in 0 until dh / 2) {
                val srow = row * (sh / 2) / (dh / 2)
                for (col in 0 until dw / 2) {
                    out[dBase + row * (dw / 2) + col] = src[sBase + srow * (sw / 2) + col * (sw / 2) / (dw / 2)]
                }
            }
        }
        return out
    }
}

/**
 * Send side (section 3A.2 and the device-agreed defaults): encodes one frame at a time at the current tier,
 * packetizes the whole frame, and emits its packets together. A keyframe that needs more than four fragments
 * or a [reportBacklog] call lowers the tier (640 to 480 to 320x240) and forces the next frame to be a keyframe.
 * Keyframes arrive on request through [requestKeyframe], limited to one per second.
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

    private var tier: Int = TIERS.indexOfFirst { it.first <= maxEdge }.let { if (it < 0) TIERS.lastIndex else it }
    private var encoder: FrameEncoder? = null
    private var encoderTier: Int = -1
    private var frameId: Long = 0L
    private var forceNext: Boolean = true

    /** Size of the current tier. */
    internal val width: Int get() = TIERS[tier].first
    internal val height: Int get() = TIERS[tier].second

    fun submitNv21(nv21: ByteArray, srcWidth: Int, srcHeight: Int, captureMs: Long) {
        submitI420(VideoFrames.nv21ToI420(nv21, srcWidth, srcHeight), srcWidth, srcHeight, captureMs)
    }

    internal fun submitI420(i420: ByteArray, srcWidth: Int, srcHeight: Int, captureMs: Long) {
        val (w, h) = TIERS[tier]
        val scaled = VideoFrames.scaleI420(i420, srcWidth, srcHeight, w, h)
        ensureEncoder(w, h)
        val force = forceNext
        forceNext = false
        val units = encoder!!.encode(scaled, captureMs * 1000L, force)
        for (unit in units) emit(unit, captureMs, w, h)
    }

    /** Caller reports sustained backlog: lower one tier and send a keyframe next. */
    fun reportBacklog() {
        downgrade()
    }

    /** PLI from the peer. Returns true when a keyframe was scheduled, false when rate-limited. */
    fun requestKeyframe(nowMs: Long): Boolean {
        if (!pliLimiter.allow(nowMs)) return false
        forceNext = true
        return true
    }

    fun release() {
        encoder?.release()
        encoder = null
        encoderTier = -1
    }

    private fun emit(unit: EncodedUnit, captureMs: Long, w: Int, h: Int) {
        val flags = if (unit.keyframe) Bv01.FLAG_KEYFRAME or Bv01.FLAG_CONFIG else 0
        val packets = Bv01.packetize(codec, flags, w, h, frameId, captureMs, unit.annexB, Bv01.MAX_FRAG_CNT)
        if (packets == null) {
            // Only a keyframe can be this large in practice. Drop it and retry smaller.
            downgrade()
            return
        }
        frameId = (frameId + 1) and 0xFFFFFFFFL
        onFrame(packets, unit.keyframe, w, h)
    }

    private fun downgrade() {
        if (tier < TIERS.lastIndex) tier++
        forceNext = true
    }

    private fun ensureEncoder(w: Int, h: Int) {
        if (encoder != null && encoderTier == tier) return
        encoder?.release()
        encoder = encoderFactory(Bv01.mimeFor(codec)!!, w, h, fps, bitrateBps)
        encoderTier = tier
    }

    companion object {
        /** Tier sizes (width, height): 640 edge, 480 edge, then 320x240. */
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
        decoder?.release()
        decoder = null
        decoderKey = null
        decoderConfig = null
        gate.reset()
    }

    private fun handle(step: Bv01Reassembler.Step, nowMs: Long) {
        if (step.gaps.isNotEmpty()) requestPli(nowMs)
        for (c in step.completed) {
            val keyframe = (c.flags and Bv01.FLAG_KEYFRAME) != 0
            // A keyframe without a complete SPS and PPS is not decoded: wait for the next keyframe and ask for one.
            val config = if (keyframe) AnnexB.config(c.payload) else null
            if (keyframe && config == null) {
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
            val d = decoderFor(c.codec, c.width, c.height, config)
            if (d.decode(c.payload, c.captureMs * 1000L)) framesDecoded++ else framesDropped++
        }
    }

    /** Rebuilds the decoder when the size changes or a keyframe brings a different SPS (profile, constraint, level). */
    private fun decoderFor(codec: Int, width: Int, height: Int, config: AnnexB.Config?): FrameDecoder {
        val key = Triple(codec, width, height)
        val configChanged = config != null && config != decoderConfig
        if (decoder == null || decoderKey != key || configChanged) {
            decoder?.release()
            decoder = decoderFactory(Bv01.mimeFor(codec)!!, width, height)
            decoderKey = key
            decoderConfig = config ?: decoderConfig
        }
        return decoder!!
    }

    private fun requestPli(nowMs: Long) {
        if (pliLimiter.allow(nowMs)) onPliNeeded(nowMs)
    }

    private fun startsWithMagic(data: ByteArray): Boolean =
        data.size >= 4 && data[0] == 0x42.toByte() && data[1] == 0x56.toByte() && data[2] == 0x30.toByte() && data[3] == 0x31.toByte()
}
