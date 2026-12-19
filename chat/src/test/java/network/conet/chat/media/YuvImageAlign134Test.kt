package network.conet.chat.media

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * K7: the planes of an Image (YUV_420_888, any pixelStride and rowStride, cropRect, no padding after the last row) convert to the
 * same ARGB as the NV12 and I420 buffer paths of the same picture.
 */
class YuvImageAlign134Test {
    private val fw = 10
    private val fh = 8
    private val cropL = 2
    private val cropT = 2
    private val vw = 6
    private val vh = 4

    private fun yv(r: Int, c: Int) = (r * 37 + c * 11 + 5) and 0xFF
    private fun uv(r: Int, c: Int) = (r * 23 + c * 71 + 90) and 0xFF
    private fun vv(r: Int, c: Int) = (r * 59 + c * 13 + 200) and 0xFF

    /** Plane bytes for rows x cols samples; the array ends at the last sample (no trailing padding). */
    private fun plane(rows: Int, cols: Int, rowStride: Int, pixelStride: Int, offset: Int, f: (Int, Int) -> Int): ByteArray {
        val len = offset + (rows - 1) * rowStride + (cols - 1) * pixelStride + 1
        val out = ByteArray(len)
        for (r in 0 until rows) for (c in 0 until cols) out[offset + r * rowStride + c * pixelStride] = f(r, c).toByte()
        return out
    }

    /** NV12 buffer of the picture: stride 10, slice 8, interleaved U,V; exactly the bytes toArgb reads. */
    private fun nv12Buffer(): ByteArray {
        val stride = fw
        val uvOffset = stride * fh
        val len = uvOffset + 2 * stride + 2 * 3 + 2
        val out = ByteArray(len)
        for (r in 0 until fh) for (c in 0 until fw) out[r * stride + c] = yv(r, c).toByte()
        // Visible chroma rows 1..2 and pairs 0..3 are the only ones read; nothing beyond the last read byte is written.
        for (r in 0 until 3) for (c in 0 until 4) {
            out[uvOffset + r * stride + c * 2] = uv(r, c).toByte()
            out[uvOffset + r * stride + c * 2 + 1] = vv(r, c).toByte()
        }
        return out
    }

    /** Fails the test with an assertion when the conversion gives no picture. */
    private fun nn(a: IntArray?): IntArray = a ?: throw AssertionError("expected an ARGB picture, got null")

    private fun expected(): IntArray =
        nn(YuvConvert.toArgb(nv12Buffer(), nv12Buffer().size, YuvConvert.CF_NV12, vw, vh, fw, fh, cropL, cropT, YuvColorSpec.DEFAULT))

    @Test fun nv12StyleImagePlanesMatchTheNv12Buffer() {
        val y = YuvPlane(plane(fh, fw, fw, 1, 0) { r, c -> yv(r, c) }, fw, 1)
        val u = YuvPlane(plane(4, 5, fw, 2, 0) { r, c -> uv(r, c) }, fw, 2)
        // An Image plane starts at its own first byte: V of an NV12 layout begins one byte into the shared buffer, so its array starts at 0.
        val v = YuvPlane(plane(4, 5, fw, 2, 0) { r, c -> vv(r, c) }, fw, 2)
        assertArrayEquals(expected(), nn(YuvConvert.planesToArgb(y, u, v, vw, vh, cropL, cropT, YuvColorSpec.DEFAULT)))
    }

    @Test fun i420StyleImagePlanesMatchTheI420Buffer() {
        val y = YuvPlane(plane(fh, fw, fw, 1, 0) { r, c -> yv(r, c) }, fw, 1)
        val u = YuvPlane(plane(4, 5, 5, 1, 0) { r, c -> uv(r, c) }, 5, 1)
        val v = YuvPlane(plane(4, 5, 5, 1, 0) { r, c -> vv(r, c) }, 5, 1)
        val i420 = ByteArray(fw * fh + 2 * 5 * 4)
        for (r in 0 until fh) for (c in 0 until fw) i420[r * fw + c] = yv(r, c).toByte()
        for (r in 0 until 4) for (c in 0 until 5) {
            i420[fw * fh + r * 5 + c] = uv(r, c).toByte()
            i420[fw * fh + 20 + r * 5 + c] = vv(r, c).toByte()
        }
        assertArrayEquals(
            nn(YuvConvert.toArgb(i420, i420.size, YuvConvert.CF_I420, vw, vh, fw, fh, cropL, cropT, YuvColorSpec.DEFAULT)),
            nn(YuvConvert.planesToArgb(y, u, v, vw, vh, cropL, cropT, YuvColorSpec.DEFAULT)),
        )
    }

    @Test fun rowStrideLargerThanWidthAndPixelStrideOneMatch() {
        // Y rowStride 16 (> width 10), chroma rowStride 8: the I420 buffer with stride 16 and slice 8 is the reference.
        val stride = 16
        val slice = 8
        val uvOff = stride * slice
        val ref = ByteArray(uvOff + 2 * 8 * 4 + 8)
        for (r in 0 until fh) for (c in 0 until fw) ref[r * stride + c] = yv(r, c).toByte()
        for (r in 0 until 4) for (c in 0 until 5) {
            ref[uvOff + r * 8 + c] = uv(r, c).toByte()
            ref[uvOff + 8 * 4 + r * 8 + c] = vv(r, c).toByte()
        }
        val y = YuvPlane(plane(fh, fw, stride, 1, 0) { r, c -> yv(r, c) }, stride, 1)
        val u = YuvPlane(plane(4, 5, 8, 1, 0) { r, c -> uv(r, c) }, 8, 1)
        val v = YuvPlane(plane(4, 5, 8, 1, 0) { r, c -> vv(r, c) }, 8, 1)
        assertArrayEquals(
            nn(YuvConvert.toArgb(ref, ref.size, YuvConvert.CF_I420, vw, vh, stride, slice, cropL, cropT, YuvColorSpec.DEFAULT)),
            nn(YuvConvert.planesToArgb(y, u, v, vw, vh, cropL, cropT, YuvColorSpec.DEFAULT)),
        )
    }

    @Test fun shortPlaneIsAFailureNotAnException() {
        // The visible area reads up to sample index 5 * 10 + 7 = 57: a plane cut to 57 bytes is short by its last read byte.
        val y = YuvPlane(plane(fh, fw, fw, 1, 0) { r, c -> yv(r, c) }.copyOf(5 * fw + 7), fw, 1)
        val u = YuvPlane(plane(4, 5, fw, 2, 0) { r, c -> uv(r, c) }, fw, 2)
        val v = YuvPlane(plane(4, 5, fw, 2, 1) { r, c -> vv(r, c) }, fw, 2)
        assertNull(YuvConvert.planesToArgb(y, u, v, vw, vh, cropL, cropT, YuvColorSpec.DEFAULT))
    }
}
