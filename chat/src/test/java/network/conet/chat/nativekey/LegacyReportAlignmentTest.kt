package network.conet.chat.nativekey

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * R2 (2026-12-08) wiring of the legacy field: the restore evaluation reads neither the start-up report nor the old armor for it, and the value is the
 * fixed one. The file name is kept from the first draft. The R1 cases (the wallet keystore judgment and the identity-clear alignment of the pre-read and
 * the record answer) are withheld for Peter's decision and are not in this file.
 */
class LegacyReportAlignmentTest {
    private val module = File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText(Charsets.UTF_8)
    private val firstIdentityRule = File("src/main/java/network/conet/chat/nativekey/FirstIdentityRule.kt").readText(Charsets.UTF_8)

    /** R2: the legacy field is the fixed value; neither legacy source is read for it at the restore evaluation. */
    @Test
    fun theLegacyFieldIsNotReadAtTheRestoreEvaluation() {
        assertTrue(module.contains("val legacy = FirstIdentityRule.legacyVerdict()"))
        assertTrue(!module.contains("FirstIdentityRule.legacyVerdict(LegacyStoreReport.readReport(ctx)"))
        assertTrue(firstIdentityRule.contains("fun legacyVerdict(): String = \"ABSENT\""))
    }
}
