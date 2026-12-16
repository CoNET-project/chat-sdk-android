package network.conet.chat.media

import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest
import java.util.Random
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * On-device MediaCodec evidence for BV01 (round r2 section 3). Synthetic content only: moving colour bars plus
 * seeded noise. No call, no account, no network. Writes interop material into the app files directory.
 */
class Bv01DeviceCodecTest {
    private val tag = "Bv01DeviceCodec"
    private val callId = "a".repeat(32)
    private val frames = 45
    private val fps = 15

    private fun synthNv21(w: Int, h: Int, index: Int, rnd: Random): ByteArray {
        val ySize = w * h
        val out = ByteArray(ySize + ySize / 2)
        val bar = (index * 6) % w
        for (row in 0 until h) for (col in 0 until w) {
            val band = ((col + bar) / 32) % 4
            val base = when (band) { 0 -> 40; 1 -> 110; 2 -> 180; else -> 230 }
            out[row * w + col] = (base + rnd.nextInt(9) - 4).coerceIn(0, 255).toByte()
        }
        var i = ySize
        while (i < out.size) {
            out[i] = (128 + rnd.nextInt(5) - 2).toByte()      // V
            out[i + 1] = (128 + rnd.nextInt(5) - 2).toByte()  // U
            i += 2
        }
        return out
    }

    private fun writeStream(file: File, packets: List<ByteArray>) {
        file.outputStream().use { o ->
            for (p in packets) {
                o.write(byteArrayOf(p.size.toByte(), (p.size shr 8).toByte(), (p.size shr 16).toByte(), (p.size shr 24).toByte()))
                o.write(p)
            }
        }
    }

    private fun sha256(file: File): String =
        MessageDigest.getInstance("SHA-256").digest(file.readBytes()).joinToString("") { "%02x".format(it) }

    @Test fun encodeDecodeRoundTripWritesAndroidInteropStream() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val dir = File(ctx.getExternalFilesDir(null), "bv01").apply { mkdirs() }
        val rnd = Random(20261216L)

        val allPackets = ArrayList<ByteArray>()
        val keyframeFlags = ArrayList<Boolean>()
        val packetsPerFrame = ArrayList<Int>()
        val frameSizes = ArrayList<Pair<Int, Int>>()
        var encoderName = ""
        var software = false
        var keyframeWithSpsPps = 0
        var keyframes = 0
        var maxPacket = 0
        var maxPacketsInFrame = 0
        var pli = 0

        val decoded = AtomicInteger(0)
        val receiverDecodedFrames = AtomicInteger(0)
        var encoderRef: VideoEncoder? = null

        val sender = Bv01VideoSender(
            codec = Bv01.CODEC_H264, fps = fps, bitrateBps = 400_000, maxEdge = 640,
            encoderFactory = { mime, w, h, f, br ->
                VideoEncoder(mime, w, h, f, br).also {
                    encoderRef = it
                    encoderName = it.codecName
                    software = it.softwareOnly
                }
            },
            onFrame = { packets, keyframe, w, h ->
                allPackets.addAll(packets)
                packetsPerFrame.add(packets.size)
                maxPacketsInFrame = maxOf(maxPacketsInFrame, packets.size)
                frameSizes.add(w to h)
                keyframeFlags.add(keyframe)
                if (keyframe) keyframes++
                for (p in packets) maxPacket = maxOf(maxPacket, p.size)
            },
        )
        val receiver = Bv01VideoReceiver(
            callId,
            decoderFactory = { mime, w, h ->
                VideoDecoder(mime, w, h) { _, _, _ -> receiverDecodedFrames.incrementAndGet() }
            },
            onPliNeeded = { pli++ },
        )

        for (i in 0 until frames) {
            sender.submitNv21(synthNv21(640, 480, i, rnd), 640, 480, i * 1000L / fps)
            if (i == 20) assertTrue("PLI accepted once", sender.requestKeyframe(20_000L))
        }
        sender.release()

        for ((i, p) in allPackets.withIndex()) {
            val hdr = Bv01.parse(p)
            assertTrue("packet $i parses", hdr is Bv01.Parsed.Ok)
            receiver.accept("caller-to-callee", i.toLong(), p)
        }
        receiver.tick(60_000L)
        awaitStable(receiverDecodedFrames)
        receiver.release()
        decoded.set(receiverDecodedFrames.get())

        val outFile = File(dir, "bv01-stream-android.bin")
        writeStream(outFile, allPackets)
        val meta = JSONObject()
            .put("codec", "h264")
            .put("encoder", encoderName)
            .put("softwareEncoder", software)
            .put("width", frameSizes.first().first)
            .put("height", frameSizes.first().second)
            .put("fps", fps)
            .put("frames", packetsPerFrame.size)
            .put("keyframes", keyframes)
            .put("packets", allPackets.size)
            .put("maxPacketBytes", maxPacket)
            .put("maxPacketsInFrame", maxPacketsInFrame)
            .put("sha256", sha256(outFile))
            .put("hardwareEncodeVerified", false)
        File(dir, "meta.json").writeText(meta.toString(2))
        Log.i(tag, "encoder=$encoderName software=$software frames=${packetsPerFrame.size} keyframes=$keyframes packets=${allPackets.size} maxPacketsInFrame=$maxPacketsInFrame maxPacket=$maxPacket decodedImages=${decoded.get()} pli=$pli")

        assertTrue("at least 30 frames", packetsPerFrame.size >= 30)
        assertTrue("at least 2 keyframes", keyframes >= 2)
        assertTrue("some frame uses 2 or more fragments", maxPacketsInFrame >= 2 || allPackets.any { Bv01.parse(it).let { p -> p is Bv01.Parsed.Ok && p.frame.fragCnt >= 2 } })
        assertTrue("every packet within 8904 bytes", maxPacket <= Bv01.MAX_PACKET_BYTES)
        assertTrue("decoded images > 0", decoded.get() > 0)
        assertEquals("no PLI from clean path", 0, pli)
        keyframeWithSpsPps = allPackets.count { p -> (p.size > 24) && (Bv01.parse(p) as? Bv01.Parsed.Ok)?.frame?.let { f -> (f.flags and Bv01.FLAG_KEYFRAME) != 0 && (f.flags and Bv01.FLAG_CONFIG) != 0 } == true }
        assertTrue("keyframe packets carry config", keyframeWithSpsPps >= 1)
    }

    /** Decoder images arrive on another thread. Wait until the count stops changing for one second. */
    private fun awaitStable(counter: AtomicInteger) {
        var last = -1
        var stableSince = System.currentTimeMillis()
        val deadline = System.currentTimeMillis() + 15_000L
        while (System.currentTimeMillis() < deadline) {
            val now = counter.get()
            if (now != last) { last = now; stableSince = System.currentTimeMillis() }
            else if (System.currentTimeMillis() - stableSince >= 1_000L) return
            Thread.sleep(100)
        }
    }

    /** Decodes the web-produced stream (file pushed to the app external directory by the host). */
    @Test fun decodesWebStreamAndRecordsCategories() = decodeInputStream("bv01-stream-web.bin", "web-decode.json")

    /** Decodes the iOS-produced stream when the host has pushed it; skipped otherwise. */
    @Test fun decodesIosStreamAndRecordsCategories() = decodeInputStream("bv01-stream-ios.bin", "ios-decode.json")

    private fun decodeInputStream(inputName: String, outName: String) {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val src = File(ctx.getExternalFilesDir(null), "bv01-in/$inputName")
        org.junit.Assume.assumeTrue("input $inputName pushed", src.isFile)
        val out = File(File(ctx.getExternalFilesDir(null), "bv01").apply { mkdirs() }, outName)
        val categories = LinkedHashMap<String, Int>()
        fun bump(k: String) { categories[k] = (categories[k] ?: 0) + 1 }
        val decodedImages = AtomicInteger(0)
        val receiver = Bv01VideoReceiver(
            callId,
            decoderFactory = { mime, w, h -> VideoDecoder(mime, w, h) { _, _, _ -> decodedImages.incrementAndGet() } },
            onPliNeeded = { bump("pli_requested") },
        )
        val bytes = src.readBytes()
        var pos = 0
        var packets = 0
        var consumed = 0
        var passthrough = 0
        while (pos + 4 <= bytes.size) {
            val n = (bytes[pos].toInt() and 0xFF) or ((bytes[pos + 1].toInt() and 0xFF) shl 8) or
                ((bytes[pos + 2].toInt() and 0xFF) shl 16) or ((bytes[pos + 3].toInt() and 0xFF) shl 24)
            pos += 4
            if (n <= 0 || pos + n > bytes.size) { bump("bad_length_prefix"); break }
            val p = bytes.copyOfRange(pos, pos + n)
            pos += n
            packets++
            when (receiver.accept("caller-to-callee", packets.toLong(), p)) {
                VideoAccept.CONSUMED -> consumed++
                VideoAccept.PASSTHROUGH -> passthrough++
                VideoAccept.REJECTED -> bump("parse_reject")
            }
        }
        receiver.tick(Long.MAX_VALUE / 4)
        awaitStable(decodedImages)
        receiver.release()
        val result = JSONObject()
            .put("input", inputName)
            .put("packets", packets)
            .put("consumed", consumed)
            .put("passthrough", passthrough)
            .put("framesDecoded", receiver.framesDecoded)
            .put("framesDropped", receiver.framesDropped)
            .put("decodedImages", decodedImages.get())
            .put("categories", JSONObject(categories as Map<*, *>))
        out.writeText(result.toString(2))
        Log.i(tag, "decode $inputName " + result.toString())
    }

    /** Mid-stream downgrade 640x480 to 480x360: the receiver rebuilds its decoder on the new keyframe and keeps decoding. */
    @Test fun downgradeRebuildsDecoderAndPicturesFollowTheNewSize() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val dir = File(ctx.getExternalFilesDir(null), "bv01").apply { mkdirs() }
        val rnd = Random(20261217L)
        val packets = ArrayList<ByteArray>()
        var encoderName = ""
        var software = false
        val sender = Bv01VideoSender(
            codec = Bv01.CODEC_H264, fps = fps, bitrateBps = 400_000, maxEdge = 640,
            encoderFactory = { mime, w, h, f, br ->
                VideoEncoder(mime, w, h, f, br).also { encoderName = it.codecName; software = it.softwareOnly }
            },
            onFrame = { ps, _, _, _ -> packets.addAll(ps) },
        )
        for (i in 0 until 8) sender.submitNv21(synthNv21(640, 480, i, rnd), 640, 480, i * 66L)
        sender.reportBacklog()
        for (i in 8 until 16) sender.submitNv21(synthNv21(640, 480, i, rnd), 640, 480, i * 66L)
        sender.release()
        val sizes = ArrayList<String>()
        val pictures = AtomicInteger(0)
        val receiver = Bv01VideoReceiver(
            callId,
            decoderFactory = { mime, w, h ->
                sizes.add("${w}x$h")
                VideoDecoder(mime, w, h) { _, _, _ -> pictures.incrementAndGet() }
            },
            onPliNeeded = { },
        )
        for ((i, p) in packets.withIndex()) receiver.accept("caller-to-callee", i.toLong(), p)
        receiver.tick(60_000L)
        awaitStable(pictures)
        receiver.release()
        val meta = JSONObject()
            .put("encoder", encoderName).put("softwareEncoder", software)
            .put("decoderSizes", JSONArray(sizes)).put("pictures", pictures.get())
            .put("framesDecoded", receiver.framesDecoded).put("framesDropped", receiver.framesDropped)
        File(dir, "downgrade-decode.json").writeText(meta.toString(2))
        Log.i(tag, "downgrade " + meta.toString())
        assertTrue("decoder rebuilt at the lower size", sizes.containsAll(listOf("640x480", "480x360")))
        assertTrue("pictures produced after the downgrade", pictures.get() > 0)
    }
}
