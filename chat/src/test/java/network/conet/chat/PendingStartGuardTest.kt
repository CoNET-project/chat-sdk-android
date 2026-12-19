package network.conet.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Source guards for the pending no-page session (r2 B1, B2, B4, R2-12, M3, P3, P5). They read the module source with comments stripped, so a
 * comment cannot satisfy a guard. A guard fails when a later edit adds a listen call outside the reviewed functions, drops a pending guard, or
     * changes the init body (pinned by SHA-256, see theInitBodyIsPinnedBySha256).
 */
class PendingStartGuardTest {
    private val module = stripComments(File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText(Charsets.UTF_8))
    private val guardianWatch = stripComments(File("src/main/java/network/conet/chat/BeamioGuardianNodeWatch.kt").readText(Charsets.UTF_8))

    private fun stripComments(src: String): String =
        src.replace(Regex("/\\*[\\s\\S]*?\\*/"), "").lines().joinToString("\n") { it.replace(Regex("//.*$"), "") }

    /**
     * The text of the function [name], from its declaration to the next member at the same indentation. A member starts with a letter, `@`,
     * `/` (KDoc) or `}`; a wrapped parameter list closes with `):` and is part of the function.
     */
    private fun fn(name: String): String {
        val start = Regex("\\n    (?:private |internal )?fun $name\\(").find(module)?.range?.first
            ?: error("$name is not declared")
        val next = Regex("\\n    [A-Za-z@/}]").find(module, start + 1)?.range?.first ?: module.length
        return module.substring(start, next)
    }

    @Test
    fun theOnlyFunctionsThatStartOrResumeAListenAreTheReviewedFive() {
        val sites = Regex("listen\\.(?:resume|start)\\(").findAll(module).map { m ->
            Regex("fun (\\w+)\\(").findAll(module.substring(0, m.range.first)).last().groupValues[1]
        }.toSet()
        assertEquals(setOf("startFromStoreInner", "appForeground", "resumeListen", "startListen", "reopenListen"), sites)
    }

    @Test
    fun aPendingSessionIsGuardedBeforeEveryResumeOrStart() {
        val fg = fn("appForeground")
        assertTrue("appForeground guards before resume", fg.indexOf("s.noPagePending") in 0 until fg.indexOf("listen.resume("))
        val rl = fn("resumeListen")
        assertTrue("resumeListen guards before resume", rl.indexOf("if (s.noPagePending)") in 0 until rl.indexOf("listen.resume("))
        val sl = fn("startListen")
        assertTrue("startListen guards before start", sl.indexOf("if (s.noPagePending) return") in 0 until sl.indexOf("listen.start("))
        val sfi = fn("startFromStoreInner")
        assertTrue(
            "startFromStoreInner guards before resume",
            sfi.indexOf("existing.noPagePending") in 0 until sfi.indexOf("listen.resume("),
        )
        // F1: the owned-complete branch re-checks the owner right before resume (89c76652 fall-through).
        assertTrue(
            "owner re-checked before resume",
            sfi.indexOf("if (sessionOwnsWallet(existing))") in 0 until sfi.indexOf("listen.resume("),
        )
        // O1: the skipped store adoption on the pending path is logged, without material.
        assertTrue("store skip logged", sfi.contains("pending session: published PGP store not adopted (pgpVaultReady=\$pgpReady)"))
    }

    /**
     * The init body is pinned by the SHA-256 of its comment-stripped text. The value is the body at commit 4 (the pin moved to 08e6ba5d, see below); it no
     * longer equals the 89c76652 body, which the B change left untouched.
     * any later edit to init fails here and must be re-reviewed before the pin moves.
     * Protocol item 4 (commit 4, J72 ③): the pin moved from 75f7d8b7 to 08e6ba5d for one line in handleInit, the adoptOwner and drain hook after the
     * session is set. The prepare completion hook of finishInit is a separate change outside this pinned body; it is not pinned.
     * strip-qa B4 (2026-12-06): the pin moved from 08e6ba5d to 15db8dad, for the six DiagTiming lines removed from handleInit and one blank
     * line left in their place. Independent review a20f215b: conditional pass (review record,
     * sha 7db6cc21).
     * Init account change (fix/sdk-android-n48-20261207, the init no longer reads the request's account and the session account is the one the
     * phrase derives): the pin moved from 15db8dad0069aaaf0fac477c49fcbc136342b5ca3e66f33640761ee63e9bb1dd to
     * 3656222d2a541eb9fed5f270dd86a2641ddb0ef16572b03e6636b04e3aa9ed88 (measured on the comment-stripped body).
     * Init identity (2026-12-08): the request's public key, passphrase and route are no longer adopted
     * (the session keys come only from the account's stored group), and the no-account answer is not_ready: the pin moved from
     * 3656222d2a541eb9fed5f270dd86a2641ddb0ef16572b03e6636b04e3aa9ed88 to e1fab1743dd7dbec0ba8f7679b995fcafd663ae52e37fffb70da8a303eea60a2.
     * NoKey store-account resolution (2026-12-11): handleInit now shares the NoPageListenPolicy wallet gate; comment-stripped pin moved from
     * e1fab1743dd7dbec0ba8f7679b995fcafd663ae52e37fffb70da8a303eea60a2 to 1ea378eac639fd52ec47f83f8ff3b0ce258f7872f0a67a67391a0a4a955cf1ba.
     * Page roster not stored as the selection table (2026-12-19): the page roster block in handleInit is removed,
     * and the comment line that replaces it is part of this body; the pin moved from 1ea378eac639fd52ec47f83f8ff3b0ce258f7872f0a67a67391a0a4a955cf1ba
     * to ab9571f91a6f9669493b22546a725c196fe4e51b7d73231fdd8050e14014fabf.
     */
    @Test
    fun theInitBodyIsPinnedBySha256() {
        val hex = java.security.MessageDigest.getInstance("SHA-256")
            .digest(fn("handleInit").toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        assertEquals("ab9571f91a6f9669493b22546a725c196fe4e51b7d73231fdd8050e14014fabf", hex)
    }

    @Test
    fun theNativeWakeIsAlwaysTheFailClosedWake() {
        val w = fn("wake")
        assertTrue("wake uses StartTrigger.WAKE", w.contains("startFromStoreInner(context, reason, StartTrigger.WAKE)"))
        assertTrue("wake does not go through the reason mapping", !w.contains("startFromStore("))
    }

    @Test
    fun theShellEntryMapsReasonsThroughTheWhitelist() {
        assertTrue(fn("startFromStore").contains("StartTrigger.of(reason)"))
    }

    @Test
    fun aStaleSessionIsClearedOnlyUnderTheLockCheck() {
        val c = fn("clearStaleSession")
        assertTrue(c.contains("synchronized(lock)"))
        assertTrue(c.contains("StaleSession.verdict(stillCurrent = session === existing, owns = sessionOwnsWallet(existing))"))
        assertTrue(c.contains("existing.destroyed = true"))
    }

    @Test
    fun aPendingArmReadsOffTheMainThreadAndStartsOnIt() {
        val a = fn("armIfReady")
        assertTrue(a.contains("io.execute"))
        assertTrue(a.contains("readPendingMaterials(ctx, s.eoa)"))
        assertTrue(a.contains("main.post"))
        val p = fn("startPendingIfReady")
        assertTrue("the mark is put back when the start is skipped", p.contains("if (!sessionOwnsWallet(s)) s.noPagePending = true"))
        assertTrue(p.indexOf("s.noPagePending = false") < p.indexOf("startListen(ctx, s)"))
    }

    @Test
    fun theSignerRequestNeverStartsTheListenItself() {
        assertTrue(!fn("installSignerForPending").contains("startListen("))
        assertTrue(!fn("provideSignerForPending").contains("startListen("))
    }

    @Test
    fun theSignerIsGivenOnlyToTheSessionThatOwnsTheWallet() {
        // F2: the host's answer installs the global signer only for the owning session, before setNativeSigner.
        val inst = fn("installSignerForPending")
        assertTrue("install checks the owner", inst.indexOf("sessionOwnsWallet(s)") in 0 until inst.indexOf("setNativeSigner("))
        // F2: the key read off the lock is dropped for a lost owner before the host is asked.
        val prov = fn("provideSignerForPending")
        assertTrue("provide checks the owner", prov.indexOf("sessionOwnsWallet(s)") in 0 until prov.indexOf("ensureReady"))
    }

    @Test
    fun theIdentityAnswerIsOnlyForAnOwnedSession() {
        assertTrue(module.contains("eoaOf = { currentSession()?.takeIf { sessionOwnsWallet(it) }?.eoa },"))
    }

    @Test
    fun theRouteRefreshSitesReArmAPendingSession() {
        val afterKpgp = Regex("refreshSessionRouteAfterVerifiedRegistration\\(ctxIn, eoa\\)[\\s\\S]{0,240}kickPendingSession\\(ctxIn, eoa\\)")
        val afterSubmit = Regex("refreshSessionRouteAfterVerifiedRegistration\\(ctx, eoa\\)[\\s\\S]{0,240}kickPendingSession\\(ctx, eoa\\)")
        assertTrue("kpgp site", afterKpgp.containsMatchIn(module))
        assertTrue("submit site", afterSubmit.containsMatchIn(module))
    }

    @Test
    fun theRosterCallbackIsWiredAfterTheStoreSucceeds() {
        assertTrue(module.contains("BeamioGuardianNodeWatch.onRosterStored = { c -> kickPendingForRoster(c) }"))
        assertTrue(
            "callback after storeChainRoster success",
            Regex("storeChainRoster\\(ctx, nodes, mailbox\\)\\) return fail\\(\"store\"\\)\\n\\s*onRosterStored\\?\\.invoke\\(ctx\\)")
                .containsMatchIn(guardianWatch),
        )
    }

    @Test
    fun theVoiceStateIsClearedUnderTheLockOnlyOnAConfirmedClear() {
        val c = fn("clearStaleSession")
        val clear = c.indexOf("if (verdict == StaleSession.Verdict.CLEAR)")
        assertTrue("the lock is taken before the verdict", c.indexOf("synchronized(lock)") in 0 until clear)
        assertTrue("voice clear is inside the CLEAR branch", c.indexOf("VoiceEphemeral.clearAll()") > clear)
        assertTrue("call stage clear is inside the CLEAR branch", c.indexOf("VoiceV4CallStage.clear()") > clear)
        assertEquals(1, Regex("VoiceEphemeral\\.clearAll\\(\\)").findAll(c).count())
    }
}
