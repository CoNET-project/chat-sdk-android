package network.conet.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * A9 (D116, SPEC-v2 §4, J386): the signed text of a plaintext envelope is its `text` field only. A `message`-only envelope has no signed text and is
 * not verified; with `text` present, `message` is never read. Synthetic data only.
 */
class SignedEnvelopeTextTest {

    private val sig = "0x" + "ab".repeat(65)

    /** A9a: an envelope that carries only `message` (and a signature) is not verified: there is no signed text. Mutation control: restoring the fallback turns this red. */
    @Test
    fun a9a_aMessageOnlyEnvelopeHasNoSignedText() {
        val env = """{"message":"hello","signMessage":"$sig"}"""
        assertNull(SignedEnvelopeText.textAndSignature(env))
    }

    /** A9b: an envelope with `text` and a signature yields exactly the text and the signature. */
    @Test
    fun a9b_aTextEnvelopeYieldsItsTextAndSignature() {
        val env = """{"text":"hello","signMessage":"$sig"}"""
        assertEquals("hello" to sig, SignedEnvelopeText.textAndSignature(env))
    }

    /** A9c: with both fields, the signed text is `text`; `message` is ignored. */
    @Test
    fun a9c_textWinsAndMessageIsIgnored() {
        val env = """{"text":"signed","message":"other","signMessage":"$sig"}"""
        assertEquals("signed" to sig, SignedEnvelopeText.textAndSignature(env))
    }

    /** A9d: a non-string `text` does not fall back to `message`; an empty signature or a non-object is not verified. */
    @Test
    fun a9d_noFallbackAndNoEmptySignature() {
        assertNull(SignedEnvelopeText.textAndSignature("""{"text":1,"message":"hello","signMessage":"$sig"}"""))
        assertNull(SignedEnvelopeText.textAndSignature("""{"text":"hello","signMessage":""}"""))
        assertNull(SignedEnvelopeText.textAndSignature("""{"text":"hello"}"""))
        assertNull(SignedEnvelopeText.textAndSignature("not json"))
    }
}
