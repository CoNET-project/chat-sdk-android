package network.conet.chat

import network.conet.chat.nativekey.AddressPgpConfig
import network.conet.chat.nativekey.AddressPgpRead
import network.conet.chat.nativekey.CallKeyJudgeFlow
import network.conet.chat.nativekey.CallKeyStore
import network.conet.chat.nativekey.CallerKeyJudge
import network.conet.chat.nativekey.ChainFixture
import network.conet.chat.nativekey.NativePgp
import network.conet.chat.nativekey.SubSpec
import network.conet.chat.nativekey.SubkeyFixture
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPLiteralDataGenerator
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyKeyEncryptionMethodGenerator
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.util.Date
import java.util.UUID
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * The pre-connection reject behind a slow incoming judgement (the queueing that the single judging thread brings).
 *
 * A slow incoming judgement holds [CallKeyJudgeFlow]'s judging thread for [holdMs], which is the flow's own bound ([CallKeyJudgeFlow.BOUND_MS]).
 * The reject is submitted to [VoiceV4PreconnectReject.worker] — the same thread, as the production entry does, minus the main-looper hop — so it
 * waits behind that judgement. It must not go out while the thread is held, and it must go out within the bound plus [marginMs], counted from the
 * start of the slow judgement. The sealed reject is then opened, and the caller-side guard accepts it, so the peer's state moves to rejected.
 *
 * The incoming judgement and its call identifiers are unique to this case. The reject's offer is the frozen wire vector, as in the reject's own tests.
 */
class VoiceV4PreconnectRejectQueueTest {
    private val day = 86_400_000L
    /** The clock of the frozen offer: the offer is valid at this time and expires after it. */
    private val now = 1796256001000L

    /** How long the slow incoming judgement holds the thread: the flow's bound, so the thread is busy for the whole bound. */
    private val holdMs = CallKeyJudgeFlow.BOUND_MS

    /**
     * The slack past the bound. After the queue is released the reject does one in-memory chain read per check and one OpenPGP armoring on the JVM;
     * 3 s covers a cold first armoring and scheduler jitter on a loaded runner (the load average here was about 6 on 18 cores).
     */
    private val marginMs = 3_000L

    private val offer: JSONObject by lazy {
        JSONObject(readResource("voice-v4/vectors/wire/offer-accept.json")).getJSONObject("offer")
    }
    private val local: String by lazy { offer.getString("to") }
    private val caller: String by lazy { offer.getString("from") }

    /** The caller's registered key: one valid encryption subkey, so the first-contact chain conditions pass. */
    private val record = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
    private val route = ChainFixture.searchKeyHex("0A1F020087998A06", record.armor)

    private lateinit var dir: File

    @Before fun setUp() {
        dir = Files.createTempDirectory("reject-queue").toFile()
    }

    @After fun tearDown() {
        dir.deleteRecursively()
    }

    private fun readResource(name: String): String =
        javaClass.classLoader!!.getResource(name)!!.readText()

    /** The test-only temporary key of [role] from the frozen fixture (public and private armor). */
    private fun testKey(role: String, private: Boolean): String {
        val keys = JSONObject(readResource("voice-v4/fixtures/test-only-pgp.json")).getJSONArray("keys")
        for (i in 0 until keys.length()) {
            val k = keys.getJSONObject(i)
            if (k.getString("role") == role) return k.getString(if (private) "privateKey" else "publicKey")
        }
        error("no test-only key for $role")
    }

    /** The production reading against one fixed chain answer, and the JVM stand-in for the OpenPGP host's armoring. */
    private fun deps(): VoiceV4PreconnectReject.Deps {
        val inner = ChainFixture.Endpoint(
            chainId = "0x36ca6",
            record = ChainFixture.recordHex(ChainFixture.base64Of(record.armor), record.subKeyIds[0]),
            backup = ChainFixture.backupHex(""),
            callFails = false,
            searchKey = route,
        )
        return VoiceV4PreconnectReject.Deps(
            store = CallKeyStore(dir),
            config = AddressPgpConfig.default,
            rpcFor = { AddressPgpRead.Rpc { method, params -> inner.call(method, params) } },
            epochOf = { eoa -> CallKeyStore.epochOf(eoa) },
            encrypt = { text, armor, done -> done(runCatching { encryptTo(armor, text) }) },
            cache = VoiceV4PreconnectReject.JudgeCache(),
        )
    }

    private fun decryptWith(privateArmor: String, armor: String): String? {
        val secret = NativePgp.parseSecret(privateArmor) ?: return null
        val out = NativePgp.decryptMessage(secret, "", armor)
        return if (out.code == "ok") out.value else null
    }

    /** OpenPGP armor of [plain] to the first encryption key of [publicArmor]. */
    private fun encryptTo(publicArmor: String, plain: String): String {
        val ring = PGPPublicKeyRing(PGPUtil.getDecoderStream(ByteArrayInputStream(publicArmor.toByteArray(Charsets.UTF_8))), BcKeyFingerprintCalculator())
        val key: PGPPublicKey = ring.publicKeys.asSequence().first { it.isEncryptionKey }
        val gen = PGPEncryptedDataGenerator(BcPGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256).setWithIntegrityPacket(true))
        gen.addMethod(BcPublicKeyKeyEncryptionMethodGenerator(key))
        val out = ByteArrayOutputStream()
        val armored = ArmoredOutputStream(out)
        val encOut = gen.open(armored, ByteArray(4096))
        val data = plain.toByteArray(Charsets.UTF_8)
        val litOut = PGPLiteralDataGenerator().open(encOut, PGPLiteralData.BINARY, "", data.size.toLong(), Date())
        litOut.write(data)
        litOut.close()
        encOut.close()
        armored.close()
        return out.toString(Charsets.UTF_8.name())
    }

    @Test fun aRejectQueuedBehindASlowIncomingJudgementIsSentWithinTheBound() {
        val callId = "hold-${UUID.randomUUID()}"
        val sessionId = "hold-session-${UUID.randomUUID()}"
        val started = CountDownLatch(1)
        val t0 = System.nanoTime()
        // A slow incoming judgement holds the call-key flow's judging thread for holdMs. It records nothing, so only the thread is held.
        CallKeyJudgeFlow.shared.request(local, callId, sessionId, "0x" + "c3".repeat(20), now + 60_000L, now, {
            started.countDown()
            Thread.sleep(holdMs)
            CallerKeyJudge.Verdict.UNCONFIRMED
        }) { }
        assertTrue("the slow judgement holds the thread", started.await(5, TimeUnit.SECONDS))

        // The reject is submitted to the reject's worker, the same way the production entry submits it.
        val sent = CountDownLatch(1)
        var answer: VoiceV4PreparedReject? = null
        VoiceV4PreconnectReject.worker.execute {
            VoiceV4PreconnectReject.prepare(deps(), local, offer, "declined", now) {
                answer = it
                sent.countDown()
            }
        }

        // While the thread is held the reject has not gone out: it waits behind the judgement.
        Thread.sleep(holdMs / 2)
        assertEquals("the reject waits behind the holding judgement", 1L, sent.count)

        // It goes out within the bound plus the margin, counted from the start of the slow judgement.
        val remaining = t0 + TimeUnit.MILLISECONDS.toNanos(CallKeyJudgeFlow.BOUND_MS + marginMs) - System.nanoTime()
        assertTrue(
            "the reject goes out within the bound plus margin",
            sent.await(remaining.coerceAtLeast(0L), TimeUnit.NANOSECONDS),
        )

        // The receiving side: the sealed reject opens with the channel key, and the caller's guard accepts it.
        val reject = answer
        assertNotNull("the reject is prepared", reject)
        val plain = decryptWith(testKey("cv", private = true), reject!!.text)
        assertNotNull("the reject opens with the channel key", plain)
        val j = JSONObject(plain!!)
        assertEquals("voice_call_reject_v1", j.getString("type"))
        assertTrue("the caller's preconnect guard accepts the reject", VoiceV4PreconnectGuard.valid(j, local, caller, now))
    }

    /** Records what the JVM's default uncaught-exception handler receives, for the length of [body]. */
    private fun withUncaughtRecorder(seen: ConcurrentLinkedQueue<Throwable>, body: () -> Unit) {
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { _, e -> seen.add(e) }
        try {
            body()
        } finally {
            Thread.setDefaultUncaughtExceptionHandler(previous)
        }
    }

    /**
     * A preparation that fails on the judging thread. The failure is caught and the entry answers null, so nothing is sent; no uncaught exception
     * reaches the JVM handler; and the next judgement queued on the same thread still completes. The failure is injected at the epoch read, which the
     * preparation makes only after the offer checks pass.
     */
    @Test fun aFailedRejectPreparationAnswersNullAndTheJudgingThreadGoesOn() {
        val seen = ConcurrentLinkedQueue<Throwable>()
        withUncaughtRecorder(seen) {
            val d = deps()
            val failing = VoiceV4PreconnectReject.Deps(
                store = d.store,
                config = d.config,
                rpcFor = d.rpcFor,
                epochOf = { throw RuntimeException("injected") },
                encrypt = d.encrypt,
                cache = VoiceV4PreconnectReject.JudgeCache(),
            )
            // A list that allows the null answer: a concurrent queue refuses it, and that refusal would hide the answer.
            val answers = java.util.concurrent.CopyOnWriteArrayList<VoiceV4PreparedReject?>()
            val answered = CountDownLatch(1)
            VoiceV4PreconnectReject.submit(failing, local, offer, "declined", now) {
                answers.add(it)
                answered.countDown()
            }
            assertTrue("the failed preparation still answers", answered.await(5, TimeUnit.SECONDS))
            assertEquals("a failed preparation answers null: nothing is sent", listOf<VoiceV4PreparedReject?>(null), answers.toList())

            val next = CountDownLatch(1)
            CallKeyJudgeFlow.shared.request(
                local, "after-${UUID.randomUUID()}", "after-session-${UUID.randomUUID()}", "0x" + "c4".repeat(20),
                now + 60_000L, now, { CallerKeyJudge.Verdict.UNCONFIRMED },
            ) { next.countDown() }
            assertTrue("the next judgement on the thread completes", next.await(5, TimeUnit.SECONDS))
            // A failing thread reports to the handler at its exit; the pause lets that report arrive before the check.
            Thread.sleep(100)
            assertTrue("no uncaught exception reaches the JVM handler: ${seen.map { it.javaClass.name }}", seen.isEmpty())
        }
    }

    /**
     * A callback that fails on the judging thread (the first requester's answer runs in the settle, on that thread). The failure is caught, no uncaught
     * exception reaches the JVM handler, and the next judgement on the thread still completes.
     */
    @Test fun aFailingCallbackOnTheJudgingThreadLeavesTheThreadRunning() {
        val seen = ConcurrentLinkedQueue<Throwable>()
        withUncaughtRecorder(seen) {
            val from = "0x" + "c5".repeat(20)
            CallKeyJudgeFlow.shared.request(
                local, "callback-${UUID.randomUUID()}", "callback-session-${UUID.randomUUID()}", from,
                now + 60_000L, now, { CallerKeyJudge.Verdict.UNCONFIRMED },
            ) { throw RuntimeException("injected") }

            val next = CountDownLatch(1)
            CallKeyJudgeFlow.shared.request(
                local, "callback-next-${UUID.randomUUID()}", "callback-next-session-${UUID.randomUUID()}", from,
                now + 60_000L, now, { CallerKeyJudge.Verdict.UNCONFIRMED },
            ) { next.countDown() }
            assertTrue("the judgement after the failing callback completes", next.await(5, TimeUnit.SECONDS))
            // A failing thread reports to the handler at its exit; the pause lets that report arrive before the check.
            Thread.sleep(100)
            assertTrue("no uncaught exception reaches the JVM handler: ${seen.map { it.javaClass.name }}", seen.isEmpty())
        }
    }
}
