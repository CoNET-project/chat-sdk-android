package network.conet.chat.media

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class AnnexBTest {
    private val sps4 = byteArrayOf(0, 0, 0, 1, 0x67, 0x42, 0x00, 0x16)
    private val pps4 = byteArrayOf(0, 0, 0, 1, 0x68, 0xCE.toByte(), 0x3C, 0x80.toByte())
    private val idr = byteArrayOf(0, 0, 1, 0x65, 0x88.toByte(), 0x84.toByte(), 0x21)

    @Test fun completeSpsAndPpsGiveProfileConstraintLevel() {
        assertEquals(AnnexB.Config(66, 0, 22), AnnexB.config(sps4 + pps4 + idr))
    }

    @Test fun threeByteStartCodesParseToo() {
        val sps3 = byteArrayOf(0, 0, 1, 0x67, 0x64, 0x00, 0x1F)
        val pps3 = byteArrayOf(0, 0, 1, 0x68, 0xEE.toByte(), 0x3C)
        assertEquals(AnnexB.Config(100, 0, 31), AnnexB.config(sps3 + pps3 + idr))
    }

    @Test fun missingPpsIsNull() {
        assertNull(AnnexB.config(sps4 + idr))
    }

    @Test fun missingSpsIsNull() {
        assertNull(AnnexB.config(pps4 + idr))
    }

    @Test fun truncatedSpsWithoutLevelIsNull() {
        val truncated = byteArrayOf(0, 0, 0, 1, 0x67, 0x42, 0x00)
        assertNull(AnnexB.config(truncated + pps4 + idr))
    }

    @Test fun spsWithForbiddenBitIsNull() {
        val bad = byteArrayOf(0, 0, 0, 1, 0xE7.toByte(), 0x42, 0x00, 0x16)
        assertNull(AnnexB.config(bad + pps4 + idr))
    }
}
