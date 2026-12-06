package network.conet.chat.nativekey

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Transaction sequence range (supplement, shellTxSeq): an integer in 0 .. 2^53 - 1, kept as Long. 1.0, 1e0, negatives, 2^53 and above, strings
 * and a missing value are bad_request. The check is [NativeSyncAck.seqOf], used by pwaEmptySignal. pwaWalletSync does not read `seq` (D116).
 */
class SeqRangeTest {
    private fun seqOfJson(text: String): Long? = NativeSyncAck.seqOf(JSONObject(text))

    @Test
    fun theBoundsAreZeroAndTwoToTheFiftyThreeMinusOne() {
        assertEquals(9007199254740991L, NativeSyncAck.MAX_SEQ)
        assertEquals(0L, seqOfJson("""{"seq":0}"""))
        assertEquals(9007199254740991L, seqOfJson("""{"seq":9007199254740991}"""))
    }

    @Test
    fun aMillisecondTimestampSequenceIsAccepted() {
        // PWA shellTxSeq is persistent and monotonic, with the millisecond timestamp as its floor (about 1.8e12).
        assertEquals(1_800_000_000_000L, seqOfJson("""{"seq":1800000000000}"""))
    }

    @Test
    fun floatingForms() {
        assertNull("1.0 is a JSON double, not an integer", seqOfJson("""{"seq":1.0}"""))
        assertNull("1e0 is a JSON double, not an integer", seqOfJson("""{"seq":1e0}"""))
        assertNull("1.5", seqOfJson("""{"seq":1.5}"""))
    }

    @Test
    fun negativesAndTooLarge() {
        assertNull("-1", seqOfJson("""{"seq":-1}"""))
        assertNull("2^53 is out of range", seqOfJson("""{"seq":9007199254740992}"""))
        assertNull("Long.MAX_VALUE is out of range", seqOfJson("""{"seq":9223372036854775807}"""))
        assertNull("beyond Long", seqOfJson("""{"seq":99999999999999999999999}"""))
    }

    @Test
    fun stringsAndMissingValuesAreNotIntegers() {
        assertNull(seqOfJson("""{"seq":"5"}"""))
        assertNull(seqOfJson("""{"seq":null}"""))
        assertNull(seqOfJson("""{}"""))
    }

    /**
     * D116 (J389, 守则第 2 条): pwaWalletSync does not read `seq`, so an out-of-range or fractional sequence neither refuses nor changes the decision.
     * Source guard on the decision file; the behaviour is in PwaSyncCipherTest.a6.
     */
    @Test
    fun theSyncDecisionDoesNotReadTheSequence() {
        val decision = java.io.File("src/main/java/network/conet/chat/nativekey/PwaSyncCipher.kt").readText(Charsets.UTF_8)
        assertFalse("the sync decision reads no seq", decision.contains("seqOf") || decision.contains("\"seq\""))
    }
}
