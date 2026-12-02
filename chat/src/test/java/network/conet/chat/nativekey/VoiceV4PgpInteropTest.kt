package network.conet.chat.nativekey

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** Test-only disposable keys from the frozen vector; never used by production entry points. */
class VoiceV4PgpInteropTest {
    @Test fun fourLanguageFixtureArmorsDecryptWithTheMatchingTemporaryKey() {
        val doc = JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/ephemeral/pgp-cross-language.json")!!.readText())
        val cases = doc.getJSONArray("cases")
        assertEquals(4, cases.length())
        val secrets = (0 until cases.length()).map { index ->
            NativePgp.parseSecret(cases.getJSONObject(index).getString("privateKey"))!!
        }
        for (i in 0 until cases.length()) {
            val item = cases.getJSONObject(i)
            assertEquals(item.getString("fingerprint"), secrets[i].fingerprint)
            val matching = NativePgp.decryptMessage(secrets[i], "", item.getString("armor"))
            assertEquals("ok", matching.code)
            assertEquals(item.getString("plaintext"), matching.value)
            val wrong = NativePgp.decryptMessage(secrets[(i + 1) % cases.length()], "", item.getString("armor"))
            assertFalse(wrong.ok)
        }
    }
}
