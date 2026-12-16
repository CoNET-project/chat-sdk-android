package network.conet.chat.opus

import org.junit.Assert.assertEquals
import org.junit.Assume
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/**
 * Vector generator and decoder entry for the cross-platform Opus vectors.
 * Inputs and outputs come from Gradle properties so no path is hard-coded:
 *   beamio.opus.hostlib  host native library directory (required to run)
 *   beamio.opus.pcm      48 kHz mono int16 LE input PCM
 *   beamio.opus.out      output directory for vectors-android-<kbps>.jsonl
 *   beamio.opus.decode   vectors file to decode (writes decode-android-from-<end>-<kbps>.json)
 * Without the properties every method is skipped.
 */
class OpusVectorToolTest {

    private val frameBytes = BeamioOpusCodec.FRAME_SAMPLES * 2
    private val frames = 1000

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    private fun pcmFrame(all: ByteArray, i: Int): ShortArray = ShortArray(BeamioOpusCodec.FRAME_SAMPLES) { s ->
        val o = i * frameBytes + s * 2
        ((all[o].toInt() and 0xFF) or (all[o + 1].toInt() shl 8)).toShort()
    }

    private fun requireNative() {
        try {
            BeamioOpusNative.ensureLoaded()
        } catch (e: UnsatisfiedLinkError) {
            Assume.assumeNoException(e)
        }
    }

    @Test
    fun generateVectorsAt20And24Kbps() {
        val pcmPath = System.getProperty("beamio.opus.pcm")
        val outDir = System.getProperty("beamio.opus.out")
        Assume.assumeTrue(pcmPath != null && outDir != null)
        requireNative()
        val pcm = File(pcmPath!!).readBytes()
        assertEquals(frames * frameBytes, pcm.size)
        val pcmHash = sha256Hex(pcm)
        for (kbps in listOf(20, 24)) {
            val codec = BeamioOpusCodec(bitrateBps = kbps * 1000)
            val sb = StringBuilder()
            sb.append("{\"v\":1,\"end\":\"android\",\"libopus\":\"1.6.1-fixed\",\"rate\":48000,\"ch\":1,")
            sb.append("\"frameMs\":60,\"kbps\":$kbps,\"pcmSha256\":\"$pcmHash\",\"frames\":$frames}\n")
            codec.use { c ->
                for (i in 0 until frames) {
                    val packet = c.encode(pcmFrame(pcm, i))
                    val container = BopuV1.build(60, fec = false, packets = listOf(packet))
                    sb.append("{\"i\":$i,\"tickMs\":${i * 60},\"bopu\":\"${hex(container)}\"}\n")
                }
            }
            File(outDir!!, "vectors-android-$kbps.jsonl").writeText(sb.toString())
        }
    }

    @Test
    fun decodeVectorsFile() {
        val src = System.getProperty("beamio.opus.decode")
        val outDir = System.getProperty("beamio.opus.out")
        Assume.assumeTrue(src != null && outDir != null)
        requireNative()
        val lines = File(src!!).readLines()
        val head = lines[0]
        val kbps = Regex("\"kbps\":(\\d+)").find(head)!!.groupValues[1].toInt()
        val encoder = Regex("\"end\":\"([a-z]+)\"").find(head)!!.groupValues[1]
        val errors = ArrayList<String>()
        val pcmOut = java.io.ByteArrayOutputStream()
        var clock = 0L
        var decoded = 0
        val pipe = OpusAudioPipe(BeamioOpusCodec(bitrateBps = 20_000)) { clock }
        fun appendPulled() {
            for (s in pipe.pull(BeamioOpusCodec.FRAME_SAMPLES)) {
                pcmOut.write(s.toInt() and 0xFF)
                pcmOut.write((s.toInt() shr 8) and 0xFF)
            }
        }
        pipe.use { p ->
            for (line in lines.drop(1)) {
                val i = Regex("\"i\":(\\d+)").find(line)!!.groupValues[1].toLong()
                val tick = Regex("\"tickMs\":(\\d+)").find(line)!!.groupValues[1].toLong()
                val hexStr = Regex("\"bopu\":\"([0-9a-f]+)\"").find(line)!!.groupValues[1]
                val container = ByteArray(hexStr.length / 2) { k -> hexStr.substring(2 * k, 2 * k + 2).toInt(16).toByte() }
                clock = tick
                when (val r = p.receive(i, container)) {
                    is ReceiveResult.Accepted -> decoded++
                    is ReceiveResult.Dropped -> errors.add("frame $i:${r.reason}")
                }
                appendPulled()
            }
            // Drain the start-up buffer so every accepted frame reaches the output once.
            repeat(OpusAudioPipe.START_SAMPLES / BeamioOpusCodec.FRAME_SAMPLES + 1) { appendPulled() }
        }
        val json = "{\"decoder\":\"android\",\"encoder\":\"$encoder\",\"kbps\":$kbps,\"frames\":$frames," +
            "\"decodedFrames\":$decoded,\"errors\":[${errors.joinToString(",") { "\"$it\"" }}]," +
            "\"pcmSha256\":\"${sha256Hex(pcmOut.toByteArray())}\"}"
        File(outDir!!, "decode-android-from-$encoder-$kbps.json").writeText(json + "\n")
    }
}
