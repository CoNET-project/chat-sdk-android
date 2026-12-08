package network.conet.chat.identity

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The account-group reads of the PGP store and the legacy copy are used inside the SDK only (the host application does not call them), so they
 * are declared `internal`, not public. Source-level checks, as the other identity tests.
 */
class PgpStoreSdkInternalTest {
    private val store = File("src/main/java/network/conet/chat/BeamioChatPgpStore.kt").readText(Charsets.UTF_8)

    private fun declarationOf(name: String): String {
        val line = store.lines().firstOrNull { it.trimStart().contains("fun $name(") }
        assertTrue("$name is declared", line != null)
        return line!!.trimStart()
    }

    @Test fun loadForAccountIsSdkInternal() {
        assertTrue(declarationOf("loadForAccount").startsWith("internal fun "))
    }

    @Test fun loadRouteForAccountIsSdkInternal() {
        assertTrue(declarationOf("loadRouteForAccount").startsWith("internal fun "))
    }

    @Test fun legacyCopyIsSdkInternal() {
        assertTrue(declarationOf("legacyCopy").startsWith("internal fun "))
    }
}
