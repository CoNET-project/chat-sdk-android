package network.conet.chat.media

/**
 * H.264 encoder parameters for the BV01 send path (iOS 134 BeamioVoiceH264Encoder: average bitrate 400 kbps, real-time, Constrained
 * Baseline, no reordering, keyframe every 2 s). The numbers are pure values so the table is unit-tested; [VideoEncoder] applies them to
 * MediaFormat. Level 3 is the level for 640x480 at 15 fps (plan V6).
 */
internal data class Bv01EncoderParams(
    val bitrateMode: Int,
    val bitrateBps: Int,
    /** MediaCodec profile constant (AVCProfileBaseline), or null to leave it unset. */
    val profile: Int?,
    /** MediaCodec level constant (AVCLevel3), or null to leave it unset. */
    val level: Int?,
    val keyIntervalSec: Int,
    val maxBFrames: Int?,
    val realtime: Boolean,
    val lowLatency: Boolean,
) {
    companion object {
        /** MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_CBR and _VBR. */
        const val BITRATE_MODE_VBR: Int = 1
        const val BITRATE_MODE_CBR: Int = 2
        /** MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline. */
        const val AVC_PROFILE_BASELINE: Int = 1
        /** MediaCodecInfo.CodecProfileLevel.AVCLevel3. */
        const val AVC_LEVEL_3: Int = 0x100
        /** The SPS profile_idc of Constrained Baseline and Baseline, as read from the bitstream (iOS checks 66). */
        const val AVC_PROFILE_BASELINE_IDC: Int = 66
        /** Android API level of MediaFormat.KEY_LOW_LATENCY. */
        const val LOW_LATENCY_MIN_SDK: Int = 30

        /** Primary configuration. Low latency only where the platform has the key (API 30 and up). */
        fun h264(bitrateBps: Int, sdkInt: Int): Bv01EncoderParams = Bv01EncoderParams(
            bitrateMode = BITRATE_MODE_VBR,
            bitrateBps = bitrateBps,
            profile = AVC_PROFILE_BASELINE,
            level = AVC_LEVEL_3,
            keyIntervalSec = 2,
            maxBFrames = 0,
            realtime = true,
            lowLatency = sdkInt >= LOW_LATENCY_MIN_SDK,
        )

        /** The configuration used before 0.2.55 (constant bitrate, no level, no low latency). Used when the primary one fails. */
        fun legacy(bitrateBps: Int): Bv01EncoderParams = Bv01EncoderParams(
            bitrateMode = BITRATE_MODE_CBR,
            bitrateBps = bitrateBps,
            profile = AVC_PROFILE_BASELINE,
            level = null,
            keyIntervalSec = 2,
            maxBFrames = null,
            realtime = false,
            lowLatency = false,
        )
    }
}
