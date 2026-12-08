package network.conet.chat.nativekey

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * add4b (J745, J587): the production accountCleanupOld run in BeamioConetChatModule wraps every adapter in the isolation, so the automatic
 * run never reaches a removing adapter. Source-level: the run is built only in accountCleanupRunFor.
 */
class AccountCleanupStopDeleteGuardTest {

    private val src = File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText(Charsets.UTF_8)

    private fun runForBody(): String {
        val start = src.indexOf("    private fun accountCleanupRunFor(ctx: Context): CleanupRun = fun(")
        assertTrue("accountCleanupRunFor is found", start >= 0)
        val next = src.indexOf("\n    private fun ", start + 10)
        return src.substring(start, if (next > start) next else src.length)
    }

    @Test
    fun theProductionRunWrapsEveryAdapterInTheIsolation() {
        val body = runForBody().lines().filterNot { it.trimStart().startsWith("//") }.joinToString("\n")
        assertTrue(
            "the adapters of the production run are passed through isolatedFromDeletion",
            body.contains(").map { AccountCleanupWiring.isolatedFromDeletion(it) }"),
        )
    }
}
