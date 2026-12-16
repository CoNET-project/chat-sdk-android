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
                    val container = BopuV1.build(60, fec = BeamioOpusCodec.INBAND_FEC, packets = listOf(packet))
                    sb.append("{\"i\":$i,\"tickMs\":${i * 60},\"bopu\":\"${hex(container)}\"}\n")
                }
            }
            File(outDir!!, "vectors-android-$kbps.jsonl").writeText(sb.toString())
        }
    }

    /** Parse one vectors file: header line then 1000 container lines. */
    private fun readVectors(path: String): Triple<String, Int, List<ByteArray>> {
        val lines = File(path).readLines()
        val head = lines[0]
        val kbps = Regex("\"kbps\":(\\d+)").find(head)!!.groupValues[1].toInt()
        val end = Regex("\"end\":\"([a-z]+)\"").find(head)!!.groupValues[1]
        val containers = lines.drop(1).map { line ->
            val hexStr = Regex("\"bopu\":\"([0-9a-f]+)\"").find(line)!!.groupValues[1]
            ByteArray(hexStr.length / 2) { k -> hexStr.substring(2 * k, 2 * k + 2).toInt(16).toByte() }
        }
        return Triple(end, kbps, containers)
    }

    /** Loss pattern: "none", or "mod10eq9" drops every frame whose seq % 10 == 9 (contract 3A verification item 3). */
    private fun isLost(seq: Int, loss: String): Boolean = when (loss) {
        "none" -> false
        "mod10eq9" -> seq % 10 == 9
        else -> throw IllegalArgumentException("unknown loss pattern $loss")
    }

    private fun pcmBytes(samples: List<ShortArray>): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        for (f in samples) for (s in f) {
            out.write(s.toInt() and 0xFF)
            out.write((s.toInt() shr 8) and 0xFF)
        }
        return out.toByteArray()
    }

    @Test
    fun decodeVectorsFile() {
        val src = System.getProperty("beamio.opus.decode")
        val outDir = System.getProperty("beamio.opus.out")
        Assume.assumeTrue(src != null && outDir != null)
        requireNative()
        val loss = System.getProperty("beamio.opus.loss") ?: "none"
        val (end, kbps, containers) = readVectors(src!!)
        val tag = "$end-$kbps-$loss"
        val errors = ArrayList<String>()
        val received = ArrayList<Pair<Long, ByteArray>>()
        containers.forEachIndexed { seq, c -> if (!isLost(seq, loss)) received.add(Pair(seq.toLong(), c)) }

        // Path A: receive -> pull (production audio object). Clock = capture tick of the arriving frame.
        val pipeOut = ArrayList<ShortArray>()
        var clock = 0L
        var pipeDecoded = 0
        var fecA = 0
        var plcA = 0
        val pipe = OpusAudioPipe(BeamioOpusCodec(bitrateBps = 20_000)) { clock }
        pipe.use { p ->
            for (seq in containers.indices) {
                if (isLost(seq, loss)) {
                    clock = (seq * 60L) + 1 // lost frame: its arrival slot passes with no packet
                } else {
                    clock = seq * 60L
                    when (val r = p.receive(seq.toLong(), containers[seq])) {
                        is ReceiveResult.Accepted -> pipeDecoded++
                        is ReceiveResult.Dropped -> errors.add("frame $seq:${r.reason}")
                    }
                }
                pipeOut.add(p.pull(BeamioOpusCodec.FRAME_SAMPLES))
            }
            // Drain the start-up buffer so every accepted frame reaches the output once.
            repeat(OpusAudioPipe.START_SAMPLES / BeamioOpusCodec.FRAME_SAMPLES + 1) {
                clock += 60L
                pipeOut.add(p.pull(BeamioOpusCodec.FRAME_SAMPLES))
            }
            val (f, pl) = p.recoveryCounts()
            fecA = f
            plcA = pl
        }

        // Path B: direct decode, same recovery rule (FEC from next packet when it carries the FEC flag, else PLC).
        val directOut = ArrayList<ShortArray>()
        val codecB = BeamioOpusCodec(bitrateBps = 20_000)
        var fecB = 0
        var plcB = 0
        codecB.use { c ->
            for (seq in containers.indices) {
                if (isLost(seq, loss)) {
                    val nextOk = seq + 1 < containers.size && !isLost(seq + 1, loss)
                    val nextFlag = nextOk && BopuV1.parse(containers[seq + 1]).fec
                    if (nextFlag) {
                        directOut.add(c.decode(BopuV1.parse(containers[seq + 1]).packets[0], decodeFec = true))
                        fecB++
                    } else {
                        directOut.add(c.decode(null))
                        plcB++
                    }
                } else {
                    directOut.add(c.decode(BopuV1.parse(containers[seq]).packets[0]))
                }
            }
        }

        File(outDir!!, "pcm-pipe-$tag.bin").writeBytes(pcmBytes(pipeOut))
        File(outDir, "pcm-direct-$tag.bin").writeBytes(pcmBytes(directOut))
        val sampleSet = (pipeOut.map { it.size } + directOut.map { it.size }).toSet()
        val json = "{\"decoder\":\"android\",\"encoder\":\"$end\",\"kbps\":$kbps,\"loss\":\"$loss\"," +
            "\"frames\":${containers.size},\"receivedFrames\":${received.size},\"pipeDecoded\":$pipeDecoded," +
            "\"pipePulls\":${pipeOut.size},\"directDecoded\":${directOut.size},\"samplesPerFrame\":${sampleSet.toList()}," +
            "\"fecPipe\":$fecA,\"plcPipe\":$plcA,\"fecDirect\":$fecB,\"plcDirect\":$plcB," +
            "\"errors\":[${errors.joinToString(",") { "\"$it\"" }}]}"
        File(outDir, "decode-android-from-$end-$kbps-$loss.json").writeText(json + "\n")
    }
}
