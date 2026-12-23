package network.conet.chat

import android.content.Context
import android.util.Log
import org.json.JSONArray
import java.io.IOException
import network.conet.chat.identity.CredFields
import network.conet.chat.identity.IdentityProvisionContract
import network.conet.chat.nativekey.LegacyPgpReader
import network.conet.chat.nativekey.MnemonicCipherV3
import network.conet.chat.nativekey.MnemonicSetStore
import network.conet.chat.nativekey.StoreAccountView
import network.conet.chat.nativekey.StoreAwareAccount
import network.conet.chat.nativekey.PwaSyncCipher
import network.conet.chat.nativekey.SessionKeyHolder
import network.conet.chat.nativekey.StoreKeyAdapter
import network.conet.chat.nativekey.NoPageListenPolicy
import network.conet.chat.nativekey.PendingArm
import network.conet.chat.nativekey.StaleSession
import network.conet.chat.nativekey.StartTrigger
import network.conet.chat.nativekey.StoreSessionAdoption
import network.conet.chat.nativekey.PrereadStoreAnswer
import network.conet.chat.nativekey.NativeMessageSigner
import network.conet.chat.nativekey.IdentityPublic
import network.conet.chat.nativekey.NativeDerivationCommands
import network.conet.chat.nativekey.VoiceChannelKeys
import network.conet.chat.nativekey.NativeOpenRules
import network.conet.chat.nativekey.MnemonicDerivation
import network.conet.chat.nativekey.LegacyReportState
import network.conet.chat.nativekey.LegacyStoreReport
import network.conet.chat.nativekey.FirstIdentityRule
import network.conet.chat.nativekey.MnemonicPreread
import network.conet.chat.nativekey.NativeSyncAck
import network.conet.chat.nativekey.PwaEmptySignal
import network.conet.chat.nativekey.NativeWallet
import network.conet.chat.nativekey.WalletAddress
import network.conet.chat.nativekey.CommandAnswerGuard
import network.conet.chat.nativekey.InitReadyAnswer
import network.conet.chat.nativekey.NativeWalletCommands
import network.conet.chat.nativekey.NativePgp
import network.conet.chat.nativekey.NativePgpVault
import network.conet.chat.nativekey.NativeAccountCreateHost
import network.conet.chat.nativekey.NativeRecoveryHost
import network.conet.chat.nativekey.AccountCleanupOld
import network.conet.chat.nativekey.AccountCleanupRun
import network.conet.chat.nativekey.AccountCleanupWiring
import network.conet.chat.nativekey.AccountPgpK
import network.conet.chat.nativekey.CleanupConfirmation
import network.conet.chat.nativekey.CleanupJournal
import network.conet.chat.nativekey.accountCleanupAck
import network.conet.chat.nativekey.AccountCleanupDispatch
import network.conet.chat.nativekey.CleanupRun
import network.conet.chat.nativekey.PgpDecryptInbound
import network.conet.chat.nativekey.PgpRestoreBridge
import network.conet.chat.nativekey.BeamioPgpMigrationImport
import network.conet.chat.nativekey.MigrationCode
import network.conet.chat.nativekey.PgpMigrationBridge
import network.conet.chat.nativekey.PgpMigrationInterrupted
import network.conet.chat.nativekey.PgpMigrationPolicy
import network.conet.chat.nativekey.NativeSessionState
import network.conet.chat.nativekey.NativeSource
import network.conet.chat.nativekey.IdentityClear
import network.conet.chat.nativekey.IdentityClearCode
import network.conet.chat.nativekey.ClearFlagFiles
import network.conet.chat.nativekey.ClearPrecheck
import network.conet.chat.nativekey.clearPrecheck
import network.conet.chat.nativekey.clearResumable
import network.conet.chat.nativekey.DeviceFlagFiles
import network.conet.chat.nativekey.PendingOwner
import network.conet.chat.nativekey.PointerRead
import network.conet.chat.nativekey.ClearGateStep
import network.conet.chat.nativekey.RedoScopeReads
import network.conet.chat.nativekey.clearGateStep
import network.conet.chat.nativekey.redoScopeSafeReading
import network.conet.chat.nativekey.ShellRecordAccounts
import network.conet.chat.nativekey.AndroidVaultFiles
import network.conet.chat.nativekey.VaultFiles
import network.conet.chat.nativekey.eraseChecked
import network.conet.chat.nativekey.pageRecordFiles
import network.conet.chat.nativekey.MigrationResult
import network.conet.chat.nativekey.SingleReply
import network.conet.chat.nativekey.migrationAccountOfName
import network.conet.chat.nativekey.OrphanSweepRule
import network.conet.chat.nativekey.SignRequestRule
import network.conet.chat.nativekey.orphanSweepMayRun
import java.io.File
import network.conet.chat.nativekey.NativeWalletVault
import network.conet.chat.nativekey.pageOwnedBy
import network.conet.chat.nativekey.ChatRouteRegister
import network.conet.chat.nativekey.AccountCreateGuard
import network.conet.chat.nativekey.NoKeyGate
import network.conet.chat.nativekey.InitNodesGate
import network.conet.chat.nativekey.ShellRecordPolicy
import network.conet.chat.localread.LocalChatEvent
import network.conet.chat.localread.LocalChatStore
import network.conet.chat.localread.NativeHistoryDelete
import network.conet.chat.localread.LocalMediaKind
import network.conet.chat.localread.LocalPage
import network.conet.chat.localread.LocalSource
import network.conet.chat.localread.LocalViewport
import network.conet.chat.localread.PageItem
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import network.conet.chat.nativekey.BeamioShellRecordImport
import network.conet.chat.nativekey.BindingCode
import network.conet.chat.nativekey.BindingDecision
import network.conet.chat.nativekey.BindingDevice
import network.conet.chat.nativekey.BindingKind
import network.conet.chat.nativekey.ChainRegistryReader
import network.conet.chat.nativekey.RegistryBudget
import network.conet.chat.nativekey.RegistryRead
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import network.conet.chat.nativekey.noWalletConfirmedBy

/**
 * Native Conet Chat module — WorkerCommand / WorkerOutbound parity with
 * `@conet.project/chat-sdk`, model 1B signing (the host PWA signs, see
 * [BeamioConetChatSignBroker]).
 *
 * Wire contract (same as the iOS `ConetChatSDK`):
 *  - PWA → native: `handleCommand({ type, reqId, … })`
 *  - native → PWA: `{ action: "chatModuleEvent", event: { type: "ready" | "ack" | "event:*", … } }`
 *    and `{ action: "chatModuleSignRequest", … }` (through the same emitter).
 */
object BeamioConetChatModule {
    private const val TAG = "BeamioConetChat"

    /** Entry / mailbox node with optional route PGP (from the PWA `setNodes`). */
    data class Node(
        val ip: String,
        val domain: String,
        val region: String,
        val armoredPublicKey: String,
    ) {
        fun asStoreNode() = BeamioChatPgpStore.SiNode(ip, domain, region, armoredPublicKey)
    }

    class Session {
        @Volatile var eoa: String = ""
        /** Wallet-owner epoch captured when this session is bound; an EOA match alone cannot survive A→B→A. */
        @Volatile var walletGeneration: Long = network.conet.chat.nativekey.AccountPointerEvents.generation()
        // The PGP private key and its passphrase are not held by the session: they live in the native PGP record
        // (nativekey.NativePgpVault), and only the native decryption reads them (§36-B).
        @Volatile var pgpPublicKeyArmored: String = ""
        @Volatile var ownRouteArmoredPublicKey: String = ""
        @Volatile var mailboxIp: String = ""
        /** Route key ID the running listen sent its last `mailbox_listen` to (log + handoff check). */
        @Volatile var listenRouteKeyId: String = ""
        @Volatile var nodes: List<Node> = emptyList()
        @Volatile var conetRpcUrl: String = "https://rpc1.conet.network"
        @Volatile var ipfsBaseUrl: String = "https://ipfs.conet.network/api"
        @Volatile var ipfsWriteBaseUrl: String = ""
        @Volatile var apiBaseUrl: String = "https://beamio.ca/api"
        @Volatile var chatIndexRegistryAddress: String = "0x1511Caa71081C84d8a591490D1b83879088EED72"
        @Volatile var chainId: Int = 224422
        @Volatile var history: BeamioConetChatHistoryStore? = null
        @Volatile var destroyed: Boolean = false
        /**
         * The app confirms each inbound message with `ackInbound` after it has
         * handled it. The mailbox is confirmed as soon as the copy is stored
         * (S1), so the local inbox holds the only copy until that confirmation.
         */
        @Volatile var deferAck: Boolean = false
        val pendingAcks = java.util.concurrent.ConcurrentHashMap<String, PendingAck>()

        /** Mailbox confirmations of stored copies: one in flight or armed per armorHash, none after the session ends (K2). */
        internal val storedAck: StoredAckRetry by lazy {
            StoredAckRetry(
                schedule = { delayMs, task -> ackRetryTimer.schedule(task, delayMs, java.util.concurrent.TimeUnit.MILLISECONDS) },
                onMain = { task -> main.post(task) },
                post = { armorHash, done -> postStoredAck(this, armorHash, done) },
            )
        }

        /**
         * A no-page session created while its PGP material or roster was incomplete (r2 R2-3, R2-7). Its listen starts only from [armIfReady],
         * which clears this mark first; no other path may start the listen of such a session.
         */
        @Volatile var noPagePending: Boolean = false
        internal var identityCheckClaimed: Boolean = false
        /** The signer holds the wallet key. Only a pending session waits for this; a complete start sets its signer before it listens. */
        @Volatile var signerReady: Boolean = false
        /** A signer attempt is on its way (ensureReady not yet answered); a second attempt is not made meanwhile (r2 M2). */
        @Volatile var signerInFlight: Boolean = false
        /** The wallet key's source, kept so the key can be read again without the lock (r2 M2). */
        @Volatile internal var pendingKeySource: network.conet.chat.nativekey.NoPageListenPolicy.WalletSource? = null

        /**
         * Protocol item 4: the prewarm store of this session while no page owns it. It is never assigned to [history], so the page's history
         * commands keep their replies. Read and written under the module lock.
         */
        @Volatile internal var warmHistory: BeamioConetChatHistoryStore? = null
        /** Prewarm state (HistoryWarm). Read and written under the module lock (M4). */
        internal var warmState: HistoryWarm.State = HistoryWarm.State.IDLE
        internal var warmAttempts: Int = 0
        internal var warmLastAttemptMs: Long = 0L
        /** False for a session created by a WAKE trigger: no prewarm for it. Set once, at creation. */
        @Volatile internal var warmAllowed: Boolean = true

        /**
         * The sender receipts of this session (routes from the page's `setRoutes`, the queue, the in-flight slots, the dedupe sets). It lives and
         * ends with the session, so a receipt is never made for another account's contacts.
         */
        internal val receipts: SenderReceipt.Pipeline = SenderReceipt.Pipeline(
            execute = { io.execute(it) },
            alive = { !destroyed && currentSession() === this && sessionOwnsWallet(this) },
            ownEoa = { eoa },
            send = { route, payload, done -> receiptSend(this, route, payload, done) },
            log = { Log.i(TAG, it) },
        )

        /**
         * Ends everything this session holds for sender receipts: routes, queue, in-flight slots and dedupe sets (the pipeline) and the messages
         * waiting for the page's `ackInbound`. Called when the session ends (identity clear) or is replaced (another account, a new page). Android has
         * no inboundGeneration; this and the `eoa` check of `setRoutes` stand in for it.
         */
        fun clearReceiptState() {
            receipts.clear()
            pendingAcks.clear()
            storedAck.cancelAll()
            cancelWarm()
        }

        /**
         * Protocol item 4: ends this session's prewarm. The prewarm store is destroyed here, synchronously (M1), and the state is terminal (M4).
         * Called under the module lock; destroy() waits at most for one queue write or local open that is in progress.
         */
        fun cancelWarm() {
            val w = warmHistory
            warmHistory = null
            warmState = HistoryWarm.State.CLOSED
            w?.destroy()
        }
    }

    /** [silentBusy] keeps the silent mark of a deferred offer, so its replay is silent too (the busy answer is not asked again). */
    class PendingAck(val plaintext: String, val from: String, val viaDomain: String, val at: Long, val silentBusy: Boolean = false)

    private val lock = Any()
    private var session: Session? = null
    private var appContext: Context? = null

    /**
     * The web emit of the last [handleCommand]. Internal, not private, so that an extension of this object can swap it (25.52AX.3). This tree
     * has no such extension: no QA source set exists, and the release source has no swap.
     */
    private val router = network.conet.chat.nativekey.EventRouter()

    /** The emit of the latest chat command (asynchronous events go here); page sync commands do not replace it ([EventRouter]). */
    internal var emitFn: ((JSONObject) -> Unit)?
        get() = router.events
        set(value) { router.events = value }

    private val listen = BeamioConetChatListenSession()

    init {
        // A real wallet-owner change invalidates route work synchronously, then stops the old mailbox. An old async
        // reply cannot pass its generation fence or reopen this listener on the main thread.
        network.conet.chat.nativekey.AccountPointerEvents.onChange = {
            routeCheckGen.incrementAndGet()
            kickOwnRouteCheck()
            listen.stop()
        }
        // A stored roster that was just refreshed may complete a pending no-page session (r2 R2-14, P5).
        BeamioGuardianNodeWatch.onRosterStored = { c -> kickPendingForRoster(c) }
        // J71, F2 (protocol item 4, commit 6): an unlock, a legacy adoption that finishes and a computed snapshot each drain the waiting history requests.
        network.conet.chat.nativekey.NativeSessionState.onReadyChanged = { MainPoster.post { drainParkedHistory() } }
        network.conet.chat.nativekey.NativeWallet.onLegacyAdoptionFinished = { MainPoster.post { drainParkedHistory() } }
        network.conet.chat.nativekey.VaultSnapshotRefresh.onSnapshotReady = { MainPoster.post { drainParkedHistory() } }
    }
    private val voiceSessions = HashSet<String>()
    private val seenArmor = network.conet.chat.nativekey.SeenArmor()
    private val main = MainPoster
    /**
     * The route submission bases, IP first when the roster is wired (25.52Y.61 第 4 项). Until then the domain only. The IP addresses are not
     * in source: they come from the global native network roster, which is not wired yet.
     */
    private val ROUTE_BASES: List<String> = listOf("https://beamio.ca")

    private val io = Executors.newCachedThreadPool { r ->
        Thread(r, "conet-chat-module").apply { isDaemon = true }
    }

    /** The unlock step of `init` (a Keystore decrypt), off the main thread; one thread, so two inits run in order. */
    private val initWorker = Executors.newSingleThreadExecutor { r ->
        Thread(r, "conet-chat-init").apply { isDaemon = true }
    }

    /**
     * Shell hook: sees every module event (messages included) even when no page
     * is attached, so the shell can act on a caller's cancel natively. Main thread.
     */
    @Volatile
    @JvmField
    var nativeObserver: ((JSONObject) -> Unit)? = null

    /**
     * Shell hook: `true` while a call rings or is up. The page's background
     * `pause` is then deferred: the mailbox listen stays connected until the call ends.
     */
    @Volatile
    @JvmField
    var keepListenWhile: (() -> Boolean)? = null

    /**
     * Shell call layer: a verified peer call-control message arrived over Chat
     * (type, callId, sessionId, recovered signer). Main thread.
     */
    @Volatile
    @JvmField
    var callControlObserver: ((type: String, callId: String, sessionId: String, from: String) -> Unit)? = null

    /**
     * The shell's busy answer (contract G1, C5). Before the caller key judgement of an admitted incoming offer, the SDK asks [provider] whether another
     * call of this device is in progress, passing that call's own callId and sessionId. True means busy: the offer is then handed over silently and is
     * not judged. Not registered (a browser, an older shell): not busy. Registration only; a later call replaces the earlier provider.
     */
    fun setNativeBusyProvider(provider: (excludingCallId: String, excludingSessionId: String) -> Boolean) {
        network.conet.chat.nativekey.NativeBusyGate.register(provider)
    }

    /**
     * The caller key verdict of an incoming call, once per call, on the main thread. `verdict` is one of `pass_same`, `pass_first_contact`,
     * `pass_changed`, `deny_mismatch`, `unconfirmed`. On anything but a pass the shell closes its call window silently (no decline is sent).
     * Registration only: the SDK keeps the observer in the judgement flow.
     */
    var callKeyVerdictObserver: ((callId: String, sessionId: String, from: String, verdict: String) -> Unit)?
        get() = network.conet.chat.nativekey.CallKeyJudgeFlow.shared.observer
        set(value) {
            network.conet.chat.nativekey.CallKeyJudgeFlow.shared.observer = value?.let { f ->
                { callId: String, sessionId: String, from: String, verdict: String ->
                    main.post { f(callId, sessionId, from, verdict) }
                }
            }
        }

    /** Armor hashes of the call-control signals already delivered (replay guard, CallControlGate). */
    private val controlReplays = CallControlGate.ReplayGuard()

    /** A pause is owed once [keepListenWhile] turns false. Main thread. */
    private var pauseOwed = false

    /** Read-only for the shell's gate: true only after a successful `init` for the native record (25.26.4c, G2). */
    fun isNativeSessionReady(): Boolean = NativeSessionState.isReady()

    /** Internal host query only. Returns null when eligible, otherwise a fixed refusal code. */
    fun voiceV4ResumeStoreGate(eoa: String): String? {
        return try {
            val ctx = appContext ?: return "not_ready"
            val state = NativeWallet.vault(ctx).state()
            if (state != NativeWalletVault.State.NoKey) return "not_ready"
            val store = storeCurrentOf(ctx)
            if (store is MnemonicSetStore.Current.Absent) return "no_key"
            if (store !is MnemonicSetStore.Current.Found) return "not_ready"
            val session = currentSession() ?: return "not_ready"
            val epoch = session.walletGeneration
            if (store.eoa != eoa || session.eoa != eoa || !sessionOwnsWallet(session)) return "not_ready"
            if (!NativeSessionState.isReadyFor(eoa) || !BeamioConetChatSignBroker.hasNativeSigner()) return "not_ready"
            if (NoKeyGate.commandGate(state, NativeSessionState.isReady(), false, store, NativeSessionState.readyEoa()) != NoKeyGate.Gate.G2) return "not_ready"
            val checked = StoreAccountView.eoaAddress(store, NativeSessionState.readyEoa()) as? network.conet.chat.nativekey.WalletCredential.Answer.Ok
                ?: return "not_ready"
            if (checked.result.opt("eoa") != eoa) return "not_ready"
            // Revalidate session identity and signer after the read.
            if (currentSession() !== session || session.eoa != eoa || session.walletGeneration != epoch ||
                !sessionOwnsWallet(session)) return "not_ready"
            if (!NativeSessionState.isReadyFor(eoa) || !BeamioConetChatSignBroker.hasNativeSigner()) return "not_ready"
            null
        } catch (e: Exception) {
            "not_ready"
        }
    }
    private var idleCheckPosted = false

    /** Request ids answered by the command now running (set per [handleCommand]). Null outside a command. */
    @Volatile
    private var answeredInCommand: MutableSet<String>? = null
    private const val IDLE_CHECK_MS = 10_000L

    /**
     * The page sync commands: each answers ONCE with an ack on the caller's own channel (the shell's window channel keeps only that ack and drops
     * every other event). They never take over the event sink ([EventRouter]). The names are the shell's `PageSyncRoute.COMMANDS`, plus the
     * page-record commands.
     */
    internal val REPLY_ONLY_COMMANDS: Set<String> = setOf(
        MailboxProbe.NAME, ChatImageUpload.NAME, ChatImageUpload.FILE_NAME,
        "pwaWalletSync", "nativeMnemonicPreread", "pwaEmptySignal",
        "nativeRepairProvide",
        "shellRecordRead", "shellRecordWrite", "voiceEphemeralPrepare", "voiceEphemeralForget",
    )

    fun isAvailable(): Boolean = true

    /**
     * Starts the warm-up of the wallet and public-identity snapshots. The shell calls it once from `Application.onCreate`, so the slow
     * StrongBox reads start before the first page command instead of at it. It reads only; it writes nothing, emits nothing and does not initialise
     * the module. A second call while a run is waiting is not repeated, and calling it again later is harmless (a valid snapshot is not read twice).
     * Never blocks: the work is on the module's own warm-up thread.
     */
    fun warmUp(context: Context) {
        network.conet.chat.nativekey.VaultWarmUp.start(context.applicationContext)
    }

    fun isRunning(): Boolean = synchronized(lock) { session != null } && listen.isRunning()

    private class ProbeReply(private val sink: (JSONObject) -> Unit, val page: ChatImageDocument? = null) : (JSONObject) -> Unit {
        val session = currentSession()
        val account = session?.eoa
        val epoch = network.conet.chat.nativekey.AccountPointerEvents.generation()
        val signer = BeamioConetChatSignBroker.probeSignerEpoch

        private fun sameOwner(): Boolean =
            currentSession() === session && session?.eoa == account && session?.destroyed != true &&
                network.conet.chat.nativekey.AccountPointerEvents.generation() == epoch &&
                BeamioConetChatSignBroker.probeSignerEpoch === signer

        fun ready(): Boolean = session != null && account != null && sameOwner() &&
            session.walletGeneration == epoch && sessionOwnsWallet(session) &&
            NativeSessionState.isReadyFor(account) && BeamioConetChatSignBroker.hasNativeSigner()

        fun accepts(event: JSONObject): Boolean = if (event.optBoolean("ok")) ready() else sameOwner()

        override fun invoke(out: JSONObject) {
            val event = out.optJSONObject("event") ?: return
            if (accepts(event)) sink(out)
        }
    }

    /**
     * Entry point for every PWA command. [emit] delivers payloads to the web layer
     * (the shell dispatches them as a `cashtreesandroid` `CustomEvent`).
     */
    private class ImageSink(val page: ChatImageDocument, val send: (JSONObject)->Unit) : (JSONObject)->Unit {
        override fun invoke(payload: JSONObject) { if (page.active()) send(payload) }
    }

    fun handleImageUpload(context: Context, body: JSONObject, page: ChatImageDocument, emit: (JSONObject)->Unit) {
        // chatImageUpload and chatFileUpload each run on their own lane of the document: separate tickets, reqId sets and engines.
        val lane = page.laneFor(body.opt("type"), body.opt("kind"))
        if (lane != null && lane.active()) handleCommand(context,body,ImageSink(lane,emit))
    }

    fun handleCommand(context: Context, body: JSONObject, emit: (JSONObject) -> Unit) {
        val type = body.optString("type", "")
        val reqId: Any? = body.opt("reqId")
        val saved = answeredInCommand
        val inst = ShellInstanceEcho.markForEntry(type, body)
        val answered: MutableSet<String> = java.util.Collections.synchronizedSet(HashSet<String>())
        answeredInCommand = answered
        try {
            // A reply-only command answers once on its own channel: it must not become the sink of later events (EventRouter). The failure answer is
            // emitted INSIDE the router's scope, so a page sync command's not_ready reaches its own emit, not the chat emit.
            val caller = when(type) {
                MailboxProbe.NAME -> ProbeReply(emit)
                ChatImageUpload.NAME, ChatImageUpload.FILE_NAME -> ProbeReply(emit,(emit as? ImageSink)?.page)
                else -> emit
            }
            router.commandGuarded(type in REPLY_ONLY_COMMANDS, caller, reqId, onException = { e ->
                // An exception that escapes a handler is unknown, not absent: the request still gets one answer, not_ready, unless an
                // answer was already decided for it. Nothing is written by this path.
                Log.w(TAG, "command $type failed: ${e.javaClass.simpleName}")
                if (CommandAnswerGuard.firstAnswer(answered, reqId)) {
                    // J71 (protocol item 4, commit 6): a history command never answers not_ready, not even for an escaped exception.
                    val failCode = when (type) {
                        "historyLoad" -> HistoryParkRegistry.Kind.LOAD.failCode
                        in HISTORY_WAIT_COMMANDS -> HistoryParkRegistry.Kind.PAGE.failCode
                        else -> NoKeyGate.NOT_READY
                    }
                    ack(reqId, false, error = failCode, shellInst = inst)
                }
            }) { handleCommandInner(context, body, caller) }
        } finally {
            answeredInCommand = saved
        }
    }

    private fun handleCommandInner(context: Context, body: JSONObject, emit: (JSONObject) -> Unit) {
        val inst = ShellInstanceEcho.markForEntry(body.optString("type", ""), body)
        val ctxIn = context.applicationContext
        if (appContext == null) {
            // r3rh 第 1 项 (PY.8 第 5 项): the redo is local-only and runs synchronously before the first command. If it fails, the wallet and
            // identity commands answer not_ready until a redo succeeds (see dispatch).
            // The marker is read before the redo, which clears it on success. The orphan sweep is for an interrupted clear only.
            val interrupted = orphanSweepMayRun(ClearFlagFiles(pageRecordFiles(ctxIn)))
            // The cleared account is the active pointer, read before the redo removes it (25.52Y.85 第 6 条, rc2.2-qa item 2).
            val involvedAccount = if (interrupted) activePointerAccount(ctxIn) else null
            retryClearRedo(ctxIn)
            // Background only; it never blocks start-up or a command. It runs only as the continuation of an interrupted clear (clear_pending
            // set, strictly read) and removes only the account that clear involves (OrphanSweepRule). No-account alone is not a reason.
            if (interrupted) {
                pgpMigrateWorker.execute {
                    runCatching { sweepOrphanMigrations(ctxIn, interrupted, involvedAccount) }
                        .onFailure { Log.w(TAG, "orphan sweep skipped") }
                }
            }
        }
        // the saved phrase is read once at start-up, in the background; the page gets the cached answer.
        appContext = ctxIn
        VoiceV4Wire.bindContext(ctxIn)
        installSignAbsentAnswer(ctxIn)
        ensurePreread(ctxIn, "command")
        // Warm-up: the wallet snapshot, then the public identity snapshot, then the K trigger below, one after the other on the one
        // warm-up thread. The StrongBox serves one operation at a time and each takes seconds on the S25, so the three are ordered instead of racing,
        // and the first page commands and the K upgrade find their snapshots ready. Non-blocking; a run already waiting is not repeated.
        // The K_pgp upgrade: once per account, after its key is readable (a Ready vault, or the store account of a vault with no record, 0.2.30);
        // asynchronous, never blocks a command. A run that ends in a retry state is released with a delay and tried again, one request per account.
        // The vault state is read on the io executor only: NativeWalletVault.state() is synchronized and slow (a keystore open), and
        // reading it on the caller's (main) thread froze the start-up (S25 contention, 2026-11-15).
        // This is step 3 of the warm-up. It runs after the two snapshots are done, and hands the work to the io executor.
        network.conet.chat.nativekey.FirstIdentityEvents.activeAccount = {
            currentSession()?.eoa?.takeIf { it.isNotEmpty() } ?: NativeSessionState.readyEoa()
        }
        network.conet.chat.nativekey.FirstIdentityEvents.sink = { payload -> emitEvent(payload) }
        network.conet.chat.nativekey.VaultWarmUp.start(ctxIn, kpgpTriggerFor(ctxIn))
        BeamioConetChatSignBroker.setEmit(emit)
        // 25.52AW.1, 25.52AU.1, 25.52AX.1: the envelope comes first, for every entry. A reqId that is missing or not valid is `bad_request` with a
        // null reqId, answered once, before any gate or state change. Integer 0 is valid and is echoed (T-179).
        if (!ShellRecordPolicy.reqIdValid(body.opt("reqId"))) {
            emitEvent(JSONObject().put("type", "ack").put("reqId", JSONObject.NULL).put("ok", false).put("error", "bad_request"))
            return
        }
        val type = body.optString("type", "")
        // Order (25.52AT.1, AU.2, AQ.2): the credential check, the command name, and the chat-channel shell-record answer come before the
        // legacy adoption, so a refused or unknown request changes no state. For a known command the adoption still runs before its gate
        // (25.25.6 U-3, U-4).
        // 25.52AT.1 step 2 (25.52AQ.2, BG.3: pgpMigrate included): a credential field of a CRED command is refused before the gate, with the field names and no values.
        if (type in CredFields.COMMANDS) {
            val names = CredFields.refusalNames(type, body)
            if (names.isNotEmpty()) {
                refuseCredential(type, body, names)
                return
            }
        }
        // shellRecord* prefix on the chat channel (25.52AZ.1, BO.4): one answer, not_supported, for every name with the prefix. The page records
        // come only through window.BeamioShellRecord (25.52AA.2).
        BridgeCommandTable.chatChannelShellRecordCode(type)?.let { code ->
            ack(echoId(body), false, error = code, shellInst = inst)
            return
        }
        // 25.52AT.1 step 3, 25.52AS.3, 25.52AT.2: a name outside the bridge command table is `unknown_command` before the gate, in every state
        // (G0 no_key, G1 not_ready, locked, busy). Nothing is read from the payload and no state changes. It is not counted (25.52AW.2).
        if (!BridgeCommandTable.isRegistered(type)) {
            Log.w(TAG, "unknown_command name=${type.take(64)}")
            ack(echoId(body), false, error = BridgeCommandTable.UNKNOWN_COMMAND, shellInst = inst)
            return
        }
        // A pre-upgrade wallet key is adopted before the no-key check, so an upgraded install keeps its wallet even
        // when the first command is `init` (25.25.6 U-3, U-4). This does nothing once a native record exists or when
        // no legacy key is left. Only the outcome is logged, never the key.
        // 2026-11-20 (G-LR-2): the legacy report reader is injected here, before any adoption; the reader itself stays at this site.
        NativeWallet.legacyReportReader = { legacyReportOf(it) }
        runCatching { NativeWallet.migrateLegacy(context) }
            .onFailure { Log.w(TAG, "legacy wallet adoption failed: ${it.javaClass.simpleName}") }
        runCatching { NativeWallet.migrateLegacyPgp(context) }
            .onFailure { Log.w(TAG, "legacy PGP adoption failed: ${it.javaClass.simpleName}") }
        // pgpDecryptInbound (25.34): reqId first, then the gate, inside the handler. It is not routed through the table.
        if (type == "pgpDecryptInbound") {
            handlePgpDecryptInbound(body)
            return
        }
        // identityPublic (25.48): G2 only, read-only. Like pgpDecryptInbound it is decided in its handler, gate first.
        if (type == "identityPublic") {
            identityPublicCommand(body)
            return
        }
        // pgpMigrate (r3at §25.52.4): decided in its handler, key fields first, before the gate (R-02).
        if (type == "pgpMigrate") {
            pgpMigrateCommand(body)
            return
        }
        // historyDeleteMessage and historyDeleteConversation (r3by §25.52AC): the gate of historyOpenConversation, then the native store.
        // The reqId is echoed as sent (a string or an integer), so the ack does not go through [ack].
        if (type == NativeHistoryDelete.MESSAGE || type == NativeHistoryDelete.CONVERSATION) {
            historyDeleteCommand(context, type, body)
            return
        }
        val route = NoKeyGate.route(type)
        // PY.14 4(c) (owner 2026-11-15): a key-only account is refused for the identity clear and the unregister, and nothing is
        // removed, shown or exported. The answer is unregister_refused with reason key_only. Continuation (2026-11-22, aligned): with
        // clear_pending strictly set, the precheck is skipped and the command reaches the redo path (the gate and identityClear checks run again). An
        // unreadable marker is not "set", so it still refuses.
        // Only clearIdentity uses the per-account key-only criterion below, and it reads the phrase record from the keystore
        // (a StrongBox decrypt, seconds on the S25). It used to be computed for EVERY command, hello included, so each command paid one decrypt on the
        // single chat-command thread. It is decided live, as before, and only here.
        if (type == "clearIdentity") {
            val vaultNow = NativeWallet.vault(context)
            val currentNow = (vaultNow.snapshotState() as? NativeWalletVault.State.Ready)?.eoa
            // key-only is per account. The snapshot flag stays, and the per-account criterion adds the cases with no valid current
            // account (a key with no phrase for the account, or no account at all). Any read failure refuses.
            val copyNow = BeamioChatWalletKeyStore.publishedCopyState(context)
            val snapNow = vaultNow.snapshotWithKeyOnly()
            val keyOnlyNow = snapNow?.keyOnly == true ||
                vaultNow.keyWithoutPhraseFor(currentNow, MnemonicSetStore(File(context.noBackupFilesDir, MnemonicSetStore.DIRECTORY)), copyNow)
            val flagsNow = ClearFlagFiles(pageRecordFiles(context))
            val stateNow = snapNow?.state
            val gateNow = stateNow?.let { NoKeyGate.gateOf(it, NativeSessionState.isReady(), keyOnly = snapNow.keyOnly == true) }
            // the G0 marker rule first (clear_incomplete), then the key-only refusal. The P3 exemption also needs the vault to be NoKey with no
            // key record, and a readable published copy.
            when (clearPrecheck(
                g2 = gateNow == NoKeyGate.Gate.G2,
                g0 = gateNow == NoKeyGate.Gate.G0,
                owner = flagsNow.clearPendingOwner(),
                currentEoa = currentNow,
                keyOnly = keyOnlyNow,
                identityClearedStrict = flagsNow.identityClearedStrict(),
                vaultNoKey = stateNow is NativeWalletVault.State.NoKey && vaultNow.keyRecordsAbsent(),
                copy = copyNow,
            )) {
                ClearPrecheck.INCOMPLETE -> {
                    ack(echoId(body), false, error = IdentityClearCode.CLEAR_INCOMPLETE, shellInst = inst)
                    return
                }
                ClearPrecheck.REFUSED_KEY_ONLY -> {
                    emitEvent(JSONObject().put("type", "ack").put("reqId", echoId(body)).put("ok", false)
                        .put("error", IdentityClearCode.UNREGISTER_REFUSED).put("reason", ClearFlagFiles.REASON_KEY_ONLY))
                    return
                }
                ClearPrecheck.PROCEED -> Unit
            }
        }
        // X-21 is retired (no key crosses the bridge): refused whether or not a key exists (25.24, 25.26.4 table C).
        if (route == NoKeyGate.Route.NOT_SUPPORTED) {
            ack(echoId(body), false, error = network.conet.chat.x21.X21Retired.ERROR, shellInst = inst)
            return
        }
        // W2 to W4 are not bridge names (25.52DP.1): unknown_command before the gate, in every state. The payload is not read.
        if (route == NoKeyGate.Route.UNKNOWN_NAME) {
            ack(echoId(body), false, error = BridgeCommandTable.UNKNOWN_COMMAND, shellInst = inst)
            return
        }
        // r2.4.8 48(1): the lifecycle route. pwaWalletSync is not gated by the state of the key; its handler checks trustedOrigin and the
        // current sequence before anything is read or written.
        if (route == NoKeyGate.Route.LIFECYCLE) {
            when (type) {
                "pwaEmptySignal" -> pwaEmptySignalCommand(body)
                else -> pwaWalletSyncCommand(body)
            }
            return
        }
        // Allowed names keep their normal semantics. Everything else is gated by the state of the native record and
        // of this session (25.26.4c): G0 no_key, G1 not_ready (init checks the EOA in dispatch), G2 as before. The
        // payload is not read for any refused name.
        if (route != NoKeyGate.Route.PASS) {
            val reqId = echoId(body)
            // r3rh 第 1 项: while the redo is blocked, each wallet or identity command first retries the redo; it is answered only once a redo
            // has succeeded. Otherwise it answers not_ready.
            // clearIdentity is exempt: the page's retry of an unfinished clear must reach it (25.52PY.4, 25.26.4c 第 3a 項).
            if (clearRedoBlocked && type != "clearIdentity") {
                retryClearRedo(context)
                if (clearRedoBlocked) {
                    // N3 (PM ruling): a history request waits for a successful redo (Wait.CLEAR); the other commands keep not_ready.
                    if (type in HISTORY_WAIT_COMMANDS) {
                        routeHistoryWait(context, type, body, HistoryParkRegistry.Wait.CLEAR)
                        return
                    }
                    ack(reqId, false, error = NoKeyGate.NOT_READY, shellInst = inst)
                    return
                }
            }
            // 25.52Y.70 第 4 项, 25.52Y.75, 25.52Y.88: the gate reads the snapshot, never the keystore on this thread. An unknown snapshot, or a
            // storage-derived lock, is answered by NoKeyGate.storageAnswer: not_ready once for the keystore names, walletStatus with the
            // unreadable reason, passcodeStatus with its status, and the historical reads with source not_ready. Nothing is read or written.
            // One read of the snapshot gives the state and the key-only flag together (31(3)): no window between the two reads.
            val snapFlag = NativeWallet.vault(context).snapshotWithKeyOnly()
            val snap = snapFlag?.state
            if (snap == null) scheduleSnapshotRefresh(context)
            NoKeyGate.storageAnswer(type, snap)?.let { answer ->
                // J71 and J72: a history read waits for its end condition; historyListConversations keeps its answer (PM Q5).
                if (answer == NoKeyGate.StorageAnswer.HISTORY_SOURCE_NOT_READY && type in HISTORY_WAIT_COMMANDS) {
                    routeHistoryWait(context, type, body, if (snap == null) HistoryParkRegistry.Wait.SESSION else HistoryParkRegistry.Wait.LOCKED)
                    return
                }
                answerStorageUnknown(reqId, answer, inst)
                return
            }
            val state = snap ?: return
            val gate = NoKeyGate.gateOf(state, NativeSessionState.isReady(), keyOnly = snapFlag?.keyOnly == true)
            // 31(3) (r2.5.17, PK-03): a readable key with no phrase is no account: walletStatus answers no_key, not not_ready (g1_uninitialized).
            val statusGate = if (route == NoKeyGate.Route.WALLET_STATUS) {
                NoKeyGate.walletStatusGate(state, NativeSessionState.isReady(), keyOnly = snapFlag?.keyOnly == true)
            } else {
                gate
            }
            // clear_pending set (strictly read): clearIdentity finishes the interrupted clear in G0 and G1 (25.26.4c 第 3a 項, 25.52Y.21 (a),
            // gate-state G0-CLR-PENDING and G1-CLR-PENDING, no-key NK-CP1). Without the marker, the gate answers as before (G0 no_key, G1 not_ready).
            // only the account the marker names resumes it; another account's marker leaves this account to its own checks.
            val currentForResume = (state as? NativeWalletVault.State.Ready)?.eoa
            if (type == "clearIdentity") {
                // G0 plan B (vectors GB-01 and GB-05b): in G0 an account marker or an unknown marker answers clear_incomplete (nothing deleted or
                // written); only the current account equal to the recorded one (or a no-account marker in G0) resumes.
                when (clearGateStep(gate == NoKeyGate.Gate.G2, gate == NoKeyGate.Gate.G0, ClearFlagFiles(pageRecordFiles(context)).clearPendingOwner(), currentForResume)) {
                    ClearGateStep.RESUME -> {
                        clearIdentity(reqId)
                        return
                    }
                    ClearGateStep.INCOMPLETE -> {
                        ack(reqId, false, error = IdentityClearCode.CLEAR_INCOMPLETE, shellInst = inst)
                        return
                    }
                    ClearGateStep.GATE -> Unit
                }
            }
            // 25.52BZ.4 (r3dz): the locked check of the gate step, after the name check and before the parameters and the no_key or not_ready
            // answers. No payload is read.
            if (NoKeyGate.lockedAnswer(type, state) != null) {
                // not_ready, with the top-level reason passcode_not_provided only for a missing passcode package (shared vectors C-25 to C-27); never `locked`.
                emitEvent(NoKeyGate.lockedAck(reqId, state))
                return
            }
            when (route) {
                NoKeyGate.Route.WALLET_STATUS -> {
                    // Store-primary rule (2026-11-22): the account the store names decides before the vault does (plain: has; v3: needs the passcode;
                    // unreadable: unknown, never no_key). Only an absent store leaves the vault answer below.
                    StoreAccountView.walletStatus(StoreAccountView.of(storeCurrentOf(context), NativeSessionState.readyEoa()), NativeSessionState.readyEoa())?.let { answer ->
                        ack(reqId, true, result = answer)
                        return
                    }
                    // S25 ANR (2026-11-19), 0.2.28 follow-up (2026-11-20): while the legacy adoption is unsettled or in flight, G0 is not final.
                    // walletStatus must not answer no_key here (the page would start onboarding while a legacy wallet may still be adopted).
                    // It answers status not_ready with reason unreadable (the page retries; not_ready without a reason is also fail-closed).
                    if (statusGate == NoKeyGate.Gate.G0 &&
                        (!NativeWallet.isLegacyWalletAdoptionSettled() || NativeWallet.isLegacyWalletAdoptionInFlight())
                    ) {
                        Log.i(TAG, "not_ready reason=adoption_in_progress cmd=walletStatus")
                        scheduleSnapshotRefresh(context)
                        ack(reqId, true, result = JSONObject().put("status", NoKeyGate.NOT_READY).put("notReadyReason", NoKeyGate.NOT_READY_UNREADABLE))
                        return
                    }
                    // 2026-11-20: no_key needs every phrase source confirmed absent (the current phrase, the sealed copies and the legacy
                    // report), the same judgment as the orphan-armor settle (NativeWallet.legacyPgpPrecheck). A read fault of a source is unknown.
                    if (statusGate == NoKeyGate.Gate.G0 && !noWalletConfirmedBy(
                            MnemonicPreread.vaultAnswerOrUnknown(NativeWallet.vault(context.applicationContext)) { legacyReportOf(context.applicationContext) },
                        )
                    ) {
                        ack(reqId, true, result = JSONObject().put("status", NoKeyGate.NOT_READY).put("notReadyReason", NoKeyGate.NOT_READY_UNREADABLE))
                        return
                    }
                    // The account pointer is read only for the phrase-only G2 answer (25.52Y.117); a failed read is unknown there.
                    //  (c): the reason is read from the vault itself (a verified phrase, or every phrase position read and none valid).
                    val vaultForReason = try { NativeWallet.vault(context.applicationContext) } catch (_: Exception) { null }
                    ack(reqId, true, result = NoKeyGate.walletStatusFor(statusGate, state, vaultForReason) {
                        BeamioShellRecordImport.flagsOf(context.applicationContext).accountAddress()
                    })
                    return
                }
                else -> Unit
            }
            // Store-primary rule (2026-11-22): with no vault record the store may still hold the account the page synced, so the command gate asks it.
            // Only G0 reads the store; the status routes and the clear steps above keep the vault gate.
            var storeView: StoreAccountView.View = StoreAccountView.View.None
            val commandGate = if (gate == NoKeyGate.Gate.G0) {
                val storeNow = storeCurrentOf(context)
                storeView = StoreAccountView.of(storeNow, NativeSessionState.readyEoa())
                NoKeyGate.commandGate(state, NativeSessionState.isReady(), snapFlag?.keyOnly == true, storeNow, NativeSessionState.readyEoa())
            } else {
                gate
            }
            when (NoKeyGate.answerFor(type, commandGate)) {
                NoKeyGate.NO_KEY -> {
                    // Off-main legacy adoption may still be settling; do not report a definitive no_key yet
                    // (would strand the page while Keystore work runs on startupExecutor).
                    if (!NativeWallet.isLegacyWalletAdoptionSettled() || NativeWallet.isLegacyWalletAdoptionInFlight()) {
                        scheduleSnapshotRefresh(context)
                        // J71 (protocol item 4, commit 6): a history command waits for the adoption to settle, which drains it; never not_ready.
                        if (type in HISTORY_WAIT_COMMANDS) {
                            routeHistoryWait(context, type, body, HistoryParkRegistry.Wait.SESSION)
                            return
                        }
                        ack(reqId, false, error = NoKeyGate.NOT_READY, shellInst = inst)
                        return
                    }
                    ack(reqId, false, error = NoKeyGate.NO_KEY, shellInst = inst)
                    return
                }
                NoKeyGate.NOT_READY -> {
                    // J71 (protocol item 4, commit 6): a history command waits, never not_ready. A v3 account needing the passcode is locked (F2).
                    if (type in HISTORY_WAIT_COMMANDS) {
                        routeHistoryWait(context, type, body, if (storeView is StoreAccountView.View.V3) HistoryParkRegistry.Wait.LOCKED else HistoryParkRegistry.Wait.SESSION)
                        return
                    }
                    // A v3 account that is not unlocked exists and needs the passcode; a store that cannot be read is unknown. Neither is no_key.
                    when (storeView) {
                        is StoreAccountView.View.V3 -> notReadyAck(reqId, NoKeyGate.NOT_READY_PASSCODE_REQUIRED, inst)
                        StoreAccountView.View.Unknown -> notReadyAck(reqId, NoKeyGate.NOT_READY_UNREADABLE, inst)
                        else -> ack(reqId, false, error = NoKeyGate.NOT_READY, shellInst = inst)
                    }
                    return
                }
                else -> Unit
            }
        }
        // 25.52Y.88 B: the page-open names pass the gate by name, so the storage check is made here, before the handler reads the keystore.
        if (type in NoKeyGate.PAGE_OPEN) {
            val snapOpen = NativeWallet.vault(context).snapshotState()
            if (snapOpen == null) scheduleSnapshotRefresh(context)
            NoKeyGate.storageAnswer(type, snapOpen)?.let { answer ->
                answerStorageUnknown(echoId(body), answer, inst)
                return
            }
        }
        dispatch(context, type, body, emit as? ProbeReply)
    }

    /** Sends the 25.52Y.88 answer: one ack for the keystore names, or the business result of a walletStatus or historical read. */
    private fun answerStorageUnknown(reqId: Any, answer: NoKeyGate.StorageAnswer, shellInst: Long? = null) {
        when (answer) {
            NoKeyGate.StorageAnswer.ACK_NOT_READY -> ack(reqId, false, error = NoKeyGate.NOT_READY, shellInst = shellInst)
            NoKeyGate.StorageAnswer.WALLET_STATUS_NOT_READY -> ack(reqId, true, result = NoKeyGate.walletStatusUnreadable())
            NoKeyGate.StorageAnswer.PASSCODE_UNKNOWN -> ack(reqId, false, error = BridgeCommandTable.UNKNOWN_COMMAND)
            NoKeyGate.StorageAnswer.HISTORY_SOURCE_NOT_READY -> ack(reqId, true, result = NoKeyGate.historySourceNotReady())
        }
    }

    private fun dispatch(context: Context, type: String, body: JSONObject, caller: ProbeReply?) {
        when (type) {
            // Protocol v1: version + capabilities (see BeamioConetChatProtocol).
            "hello" -> {
                // The host's own installed version (v156 §176.3), read at run time from the context of this call. It does not depend on appContext being
                // set, so hello is never answered without a context to read from. Absent when unreadable or invalid (the host is then old).
                val nativeApp = BeamioConetChatProtocol.readHostNativeApp(context.applicationContext)
                ack(echoId(body), true, result = BeamioConetChatProtocol.helloResult(nativeApp))
            }
            "init" -> handleInit(body)
            "setRoutes" -> handleSetRoutes(body)
            "setNodes" -> currentSession()?.let { s -> body.optJSONArray("nodes")?.let { s.nodes = parseNodes(it) } }
            "nodesResponse" -> Unit
            "send" -> handleSend(body)
            "sendGroup", "issueGroupRoster", "issueGroupTombstone" -> handleGroup(body)
            "queryPresence" -> handleQueryPresence(body)
            "queryNativeWake" -> handleQueryNativeWake(body)
            "historyLoad" -> handleHistoryLoad(context, body)
            "historyRead" -> handleHistoryRead(context, body)
            "historyOpenConversation" -> handleHistoryOpen(context, body)
            "historyLoadOlder" -> handleHistoryLoadOlder(context, body)
            "historyReportLayout" -> handleHistoryReportLayout(body)
            "historyClearCache" -> handleHistoryClearCache(body)
            "historyFullSync" -> handleHistoryFullSync(body)
            "historyImportBatch" -> handleHistoryImportBatch(body)
            "historyVerifyImport" -> handleHistoryVerifyImport(body)
            "historyAppend" -> handleHistoryAppend(body)
            "mailboxCommand" -> handleMailboxCommand(body)
            "ownMailboxCommand" -> {
                currentSession()?.let { body.put("routerArmoredPublicKey", it.ownRouteArmoredPublicKey) }
                handleMailboxCommand(body)
            }
            "voiceEphemeralPrepare" -> handleVoiceEphemeral(body, prepare = true)
            "voiceEphemeralForget" -> handleVoiceEphemeral(body, prepare = false)
            "voiceFrame" -> handleVoiceFrame(body)
            "voiceListen" -> handleVoiceListen(body)
            "voiceUnlisten" -> handleVoiceUnlisten(body)
            "pause" -> main.post { requestPause() }
            "ackInbound" -> handleAckInbound(body)
            "resume" -> main.post {
                // The shell reported the app in the background: the page (or a
                // wake event it got) does not reopen the listen there.
                if (!BeamioListenPolicy.pageResumeApplies(lifecycleKnown, appInForeground, keepListenWhile?.invoke() == true)) {
                    Log.i(TAG, "page resume ignored: app in the background")
                    return@post
                }
                pauseOwed = false
                resumeListen()
            }
            "destroy" -> destroy()
            "clearIdentity" -> clearIdentity(echoId(body))
            "provisionIdentity" -> provisionIdentity(body)
            "walletAddress" -> walletAddressCommand(body)
            "nativeIdentityCheck" -> nativeIdentityCheckCommand(body)
            "uiLockState" -> uiLockStateCommand(body)
            // "chatFileUpload" is written as a literal so BridgeCommandTableTest reads it from this arm (it reads the arrow lines by name).
            ChatImageUpload.NAME, "chatFileUpload" -> {
                val page=caller?.page
                val owner=caller?.account
                val rid=echoId(body)
                if (caller==null || owner==null || page==null || rid==null || !page.active() || !caller.ready()) {
                    ack(rid,false,error=NoKeyGate.NOT_READY);return
                }
                val account=owner.lowercase()
                page.process(context.cacheDir,body,account,caller::ready,{
                    check(page.active() && caller.ready())
                    checkNotNull(BeamioConetChatSignBroker.signCurrentProbe(caller.signer,account,account))
                }) { result ->
                    // The EventRouter command context has exited. Reply only to the initiating page.
                    val event=JSONObject().put("type","ack").put("reqId",rid).put("ok",result!=null)
                    if(result==null)event.put("error",NoKeyGate.NOT_READY) else event.put("result",result)
                    main.post {
                        if(page.active() && caller.ready()) caller(JSONObject().put("action","chatModuleEvent").put("event",event))
                    }
                }
            }
            MailboxProbe.NAME -> {
                val account = caller?.account
                if (caller == null || account == null || !caller.ready()) {
                    ack(echoId(body), false, error = NoKeyGate.NOT_READY)
                    return
                }
                emitEvent(MailboxProbe.reply(body, echoId(body) ?: JSONObject.NULL, account, caller::ready) { text ->
                    if (!caller.ready()) null else BeamioConetChatSignBroker.signCurrentProbe(caller.signer, account, text)
                })
            }
            "gossipSign" -> gossipSignCommand(body)
            "nativeRecoveryOpen" -> nativeRecoveryOpenCommand(body)
            "pwaWalletSync" -> pwaWalletSyncCommand(body)
            "pwaEmptySignal" -> pwaEmptySignalCommand(body)
            "nativeMnemonicPreread" -> nativeMnemonicPrereadCommand(body)
            "nativeAccountCreateOpen" -> nativeAccountCreateOpenCommand(body)
            // Derivation (§25.15.3 C5, §25.43): the key is unlocked here and cleared after the call. W2, W3 and W4 are not
            // bridge commands (§25.37.4 補充, r3al): they stay in-process and are not dispatched here.
            "deriveSubkeys" -> derivationCommand(body) { key, eoa ->
                NativeDerivationCommands.deriveSubkeys(key, body.optString("accountKey", ""), eoa)
            }
            "ephemeralSign" -> emitEvent(derivationAck(PgpDecryptInbound.reqIdOf(body), NativeDerivationCommands.ephemeralSign(body)))
            // C1 historySign is in-process only (§25.43.3): the bridge answers not_supported, and nothing else.
            "historySign" -> emitEvent(
                derivationAck(PgpDecryptInbound.reqIdOf(body), NativeDerivationCommands.Outcome.fail(NativeDerivationCommands.NOT_SUPPORTED)),
            )
            "pgpRestoreEvaluate" -> pgpRestoreCommand(body, evaluateOnly = true)
            "pgpRestore" -> pgpRestoreCommand(body, evaluateOnly = false)
            "pgpUpgradeRetry" -> pgpUpgradeRetryCommand(body)
            "accountCleanupOld" -> accountCleanupOldCommand(body)
            "pgpIdentityCreate" -> pgpIdentityCreateWaiting(body)
            "chatRouteRegister" -> chatRouteRegisterCommand(body)
            "accountCreateRegister" -> accountCreateRegisterCommand(body)
            else -> {
                // Unreachable while the table and this dispatch agree (BridgeCommandTableTest). Answered the same way if they ever diverge.
                Log.w(TAG, "unknown_command name=${type.take(64)}")
                ack(echoId(body), false, error = BridgeCommandTable.UNKNOWN_COMMAND)
            }
        }
    }

    /** PWA answered a `chatModuleSignRequest`. */
    fun fulfillSign(body: JSONObject) = BeamioConetChatSignBroker.fulfill(body)

    // ---- init / routes / nodes -----------------------------------------------------

    /**
     * The API base an `init` payload leaves in the session: a non-blank `apiBaseUrl` in the payload overrides; a blank or absent one
     * keeps [current] (the session default, `https://beamio.ca/api`).
     */
    internal fun resolveApiBase(payload: JSONObject, current: String): String = payload.optString("apiBaseUrl", "").ifBlank { current }

    private fun handleInit(body: JSONObject) {
        val reqId = echoId(body)
        val ctx = appContext ?: return
        val payload = body.optJSONObject("payload")
        if (payload == null) {
            ack(reqId, false, error = "missing_payload")
            return
        }
        // identity.native-keys.v1 (spec 25.19.2, 25.19.3, 25.20.1): the contract checks the init payload before any state
        // changes. Key material is refused. The request's EOA is not read (冷启动唯一变量第 9 条 (1)).
        when (val checked = IdentityProvisionContract.validate(IdentityProvisionContract.Command.INIT, payload)) {
            is IdentityProvisionContract.Result.Reject -> {
                Log.w(TAG, "init refused: ${checked.error}")
                ack(reqId, false, error = checked.error)
                return
            }
            is IdentityProvisionContract.Result.Accept -> Unit
        }
        // G1 (25.26.4c item 4): a native record exists and this session is not ready. The account is the record's own, derived from its phrase;
        // the EOA in the payload is not compared (D116, 守则「冷启动唯一变量」: an account field of a request never decides the entry).
        // 25.52Y.75: the snapshot, never the keystore on this thread. An unknown snapshot is not_ready once, with nothing changed.
        val vaultNow = NativeWallet.vault(ctx).snapshotState() ?: run {
            scheduleSnapshotRefresh(ctx)
            ack(reqId, false, error = NoKeyGate.NOT_READY)
            return
        }
        if (NoKeyGate.gateOf(vaultNow, NativeSessionState.isReady(), keyOnly = NativeWallet.vault(ctx).snapshotKeyOnly()) == NoKeyGate.Gate.G1) {
            if (vaultNow !is NativeWalletVault.State.Ready) {
                notReadyAck(reqId, NoKeyGate.lockedReasonOf(vaultNow, NativeWallet.vault(ctx)))
                return
            }
            // Y.29 / Y.32: the nodes rule of the G1 identity-only init, after the EOA check. A refusal is not ready, and the
            // session is not changed. G2 init is not under this rule (§25.52GJ).
            InitNodesGate.errorOf(InitNodesGate.verdict(payload) { BeamioChatPgpStore.loadSiNodes(ctx).size })?.let { code ->
                Log.w(TAG, "init refused in G1: $code (nodes rule, Y.29/Y.32); no ready, nodes unchanged")
                ack(reqId, false, error = code)
                return
            }
        }
        // 冷启动唯一变量第 9 条 (2): Ready uses its own account; only a confirmed NoKey may resolve from the current mnemonic set.
        // The request's account field is never read. Locked and unknown states remain not_ready.
        val idEoa = when (val account = resolveWalletAccount(ctx, vaultNow)) {
            is NoPageListenPolicy.WalletAccountResult.Available -> normalizeAddress(account.account.eoa)
            is NoPageListenPolicy.WalletAccountResult.Refused -> {
                ack(reqId, false, error = NoKeyGate.NOT_READY)
                return
            }
        }
        // A listen started without the page (call push) for this wallet: the page
        // takes it over as it is. No reconnect, and the messages it holds unconfirmed
        // are handed to the page below.
        val running = currentSession()
        val attach = running != null && idEoa.isNotEmpty() && running.eoa == idEoa && listen.isActive()
        val s = if (attach) running!! else Session()
        if (!attach) {
            if (running != null && running.eoa != idEoa) {
                network.conet.chat.nativekey.VoiceEphemeral.clearAll()
                VoiceV4CallStage.clear()
                // An account switch only moves to the new account's group (callkeys_v1/<eoa>.json, the judge's cache per account). The account
                // switched away from keeps its call keys and judgements: groups isolate, nothing is deleted (冷启动唯一变量 第 9 条 (3)).
                // Clearing an account is a separate path (identityClear), which still clears its call keys and judgements.
            }
            // The native unlock persists across a UI lock and a hot restore (supplement 2026-11-20). Only a different account clears it.
            val nativeEoa = NativeSessionState.readyEoa()
            if (nativeEoa != null && idEoa.isNotEmpty() && nativeEoa != idEoa.lowercase()) NativeSessionState.reset()
            synchronized(lock) {
                listen.stop()
                // The replaced session's contacts and unconfirmed messages end with it: no receipt is made for them under the new session.
                session?.clearReceiptState()
                session?.history?.destroy()
                session = s
                main.post { historyParking.adoptOwner(s); drainParkedHistory() }
            }
        }
        main.post { pauseOwed = false }
        s.deferAck = payload.optBoolean("deferAck", false) || (attach && s.deferAck)
        if (s.deferAck && !attach) {
            // A new page has seen nothing: let the mailbox's redelivery of
            // messages the previous page never confirmed reach it again.
            seenArmor.clear()
        }

        // A4 audit (F1): `identity.pgpPrivateKeyArmored` and `identity.pgpPassphrase` are refused before this point. validate(INIT) above is
        // recursive and rejects every forbidden key name (key_over_bridge_refused), so these two reads only ever see empty values. They are kept
        // until P-IMP-PGP removes them (spec 25.19.4 step 4); see BridgeKeyAuditTest.
        var pgpArmorInInit = ""
        val pgpPassphraseInInit = ""
        s.eoa = idEoa
        payload.optJSONObject("identity")?.let { id ->
            pgpArmorInInit = id.optString("pgpPrivateKeyArmored", "")
            // The request's public key, passphrase and route are not adopted: session keys come only from this account's stored group,
            // or from the SDK's own restore or create.
            s.mailboxIp = id.optString("mailboxIp", "")
        }
        if (s.ownRouteArmoredPublicKey.isEmpty() || s.pgpPublicKeyArmored.isEmpty()) {
            (try { BeamioChatPgpStore.loadForAccount(ctx, s.eoa) } catch (_: IOException) { null })?.let { kc ->
                if (s.pgpPublicKeyArmored.isEmpty()) s.pgpPublicKeyArmored = kc.publicKeyArmor
                if (s.ownRouteArmoredPublicKey.isEmpty()) s.ownRouteArmoredPublicKey = kc.routePublicKeyArmor
                if (s.mailboxIp.isEmpty()) s.mailboxIp = kc.mailboxIp
                // Current account (2026-11-20): the native wallet's EOA first, then the web-reported EOA (KEY_EOA_WEB); never KEY_EOA.
                if (s.eoa.isEmpty()) {
                    s.eoa = (try { NativeWallet.vault(ctx).publicEoaIfReadable() } catch (_: Exception) { null })
                        ?: kc.eoa.takeIf { it.isNotBlank() }?.let { normalizeAddress(it) }
                        ?: ""
                }
            }
        }
        network.conet.chat.nativekey.FirstIdentityEvents.flush()
        s.conetRpcUrl = payload.optString("conetRpcUrl", "").ifBlank { s.conetRpcUrl }
        s.ipfsBaseUrl = payload.optString("ipfsBaseUrl", "").ifBlank { s.ipfsBaseUrl }
        s.ipfsWriteBaseUrl = payload.optString("ipfsWriteBaseUrl", "")
        s.apiBaseUrl = resolveApiBase(payload, s.apiBaseUrl)
        s.chatIndexRegistryAddress = payload.optString("chatIndexRegistryAddress", "")
            .ifBlank { s.chatIndexRegistryAddress }
        if (payload.has("chainId")) s.chainId = payload.optInt("chainId", s.chainId)

        val nodesRaw = payload.optJSONArray("nodes")
        if (nodesRaw != null) {
            s.nodes = parseNodes(nodesRaw)
        } else {
            val saved = BeamioChatPgpStore.loadSiNodes(ctx)
            if (saved.isNotEmpty()) s.nodes = saved.map { Node(it.ip, it.domain, it.region, it.armoredPublicKey) }
        }
        // `routes` in init is not read: the page gives routes with `setRoutes` (validated, with its eoa) once the identity is ready.

        // The EOA is what G2 needs (§25.26.4c). The PGP key is not required here: a recovered wallet has none until pgpRestore
        // runs, and pgpRestore needs G2 (§25.30.2 step 1). PGP-dependent chat features stay off until then.
        if (s.eoa.isEmpty()) {
            ack(reqId, false, error = NoKeyGate.NOT_READY)
            return
        }

        // The K warm-up may have completed before this page created its session. Recover only the
        // same account's route whose registration/readback was recorded by FirstIdentityCoordinator.
        if (s.ownRouteArmoredPublicKey.isBlank()) {
            val routeRoster = s.nodes.map { it.domain to it.armoredPublicKey }
            val registeredRoute = network.conet.chat.nativekey.FirstIdentityRegistered.routeArmor(s.eoa, routeRoster)
            val accepted = SessionRouteRefresh.verifiedRouteForSession(
                sessionEoa = s.eoa,
                activeSessionEoa = s.eoa,
                registeredEoa = s.eoa,
                routeArmor = registeredRoute,
            )
            if (accepted != null) {
                val routeKeyId = BeamioOwnRouteCheck.routeKeyId(accepted)
                if (routeKeyId.isNotBlank()) {
                    s.ownRouteArmoredPublicKey = accepted
                    s.nodes.firstOrNull { it.domain.equals(routeKeyId, ignoreCase = true) }
                        ?.let { s.mailboxIp = it.ip }
                }
            }
        }

        // Keep the killed-app voice path working: it reads the route / roster from here (public material only).
        try {
            val upsert = JSONObject()
                .put("publicKeyArmor", s.pgpPublicKeyArmored)
                .put("eoa", s.eoa)
            // An omitted route key stays omitted (r3aj): no empty string stands in for it.
            if (s.ownRouteArmoredPublicKey.isNotEmpty()) upsert.put("routePublicKeyArmor", s.ownRouteArmoredPublicKey)
            BeamioChatPgpStore.upsertFromWeb(ctx, upsert)
            // The page roster is not stored as the selection table: entries come only from the verified chain table.
        } catch (e: Exception) {
            Log.w(TAG, "persist identity: ${e.message}")
        }

        val host = BeamioOpenPgpHost.shared(ctx)
        host.ensureReady { ok ->
            if (!ok) {
                ack(reqId, false, error = "openpgp_not_ready")
                return@ensureReady
            }
            adoptNativeWallet(ctx, host, reqId, s.eoa) {
                val pgpOk = storeInitPgp(ctx, reqId, s.eoa, pgpArmorInInit, pgpPassphraseInInit)
                if (pgpOk) {
                    finishInit(ctx, reqId, s, attach)
                }
            }
        }
    }

    /**
     * Signing uses only the native vault key (spec 25.20.1). The vault must hold the session's account
     * with a passed readback. Otherwise init is refused and the user imports the key natively: nothing is
     * accepted from the bridge, and the page does not sign for the wallet.
     */
    /**
     * `init`'s PGP fields (to be removed with P-IMP-PGP). A key in the payload is written to the native PGP record for
     * the wallet's account, after the wallet check. Nothing is kept in the session, and nothing goes back to the page.
     * With no key in the payload, the existing record stands. Returns `false` after acking an error.
     */
    private fun storeInitPgp(ctx: Context, reqId: Any, eoa: String, armor: String, passphrase: String): Boolean {
        if (armor.isEmpty()) return true
        return when (NativeWallet.pgpFor(ctx, eoa).put(eoa, armor, passphrase)) {
            // The legacy copy L is kept (r3as §25.52.3): this version never clears it.
            NativePgpVault.Put.OK -> true
            else -> {
                ack(reqId, false, error = "pgp_key_rejected")
                false
            }
        }
    }

    private fun adoptNativeWallet(
        ctx: Context,
        host: BeamioOpenPgpHost,
        reqId: Any,
        eoa: String,
        done: () -> Unit,
    ) {
        // An unreadable stored wallet is unknown: init answers not_ready and adopts, imports and writes nothing (25.52CS.2).
        val vault = try {
            // 2026-11-20 (G-LR-2): the legacy report reader is injected here, before any adoption; the reader itself stays at this site.
            NativeWallet.legacyReportReader = { legacyReportOf(it) }
            NativeWallet.migrateLegacy(ctx)
            NativeWallet.vault(ctx)
        } catch (_: Exception) {
            ack(reqId, false, error = NoKeyGate.NOT_READY)
            return
        }
        // 25.52Y.75: the snapshot. An unknown state is not_ready: nothing is adopted, imported or written (25.52CS.2).
        val known: NativeWalletVault.State = vault.snapshotState() ?: run {
            Log.i(TAG, "not_ready reason=keystore_unreadable cmd=init")
            scheduleSnapshotRefresh(ctx)
            ack(reqId, false, error = NoKeyGate.NOT_READY)
            return
        }
        when (val st = known) {
            is NativeWalletVault.State.Ready -> {
                // D116: the vault's own account is the one that unlocks; the payload's EOA is not compared (no address_mismatch on init).
                // The unlock is a StrongBox decrypt and the key-only check used to be a live compute (PRESENCE and two more
                // decrypts), all on the main thread when the OpenPGP host was still booting: 12.5 s of main-thread blocking. They run on the init worker
                // (one thread, so two inits stay in order as they did on main), the key-only flag is the snapshot's vouched for by the records' signature
                // (live only if the files changed), and the rest of the init (`done`) goes back to the main thread as before.
                initWorker.execute {
                    // Every outcome answers: an exception here used to leave init with no answer (the page's 180 s timeout). A fault is unknown and
                    // retryable (not_ready, unreadable), never no_key.
                    val outcome = try {
                        network.conet.chat.nativekey.InitUnlock.run(
                            vault,
                            setSigner = { BeamioConetChatSignBroker.setNativeSigner(it) },
                            clearSigner = { BeamioConetChatSignBroker.clearNativeSigner() },
                            markReady = { NativeSessionState.markReady(st.eoa) },
                        )
                    } catch (_: Exception) {
                        // Only an Exception: an Error (out of memory and the like) has been cleaned up by InitUnlock and propagates, it is not an answer.
                        network.conet.chat.nativekey.InitUnlock.Outcome.UNREADABLE
                    }
                    when (outcome) {
                        network.conet.chat.nativekey.InitUnlock.Outcome.UNREADABLE -> {
                            // A keystore or storage read that fails is unknown, never a missing record (retryable; nothing is deleted).
                            notReadyAck(reqId, NoKeyGate.NOT_READY_UNREADABLE)
                        }
                        // The record opened and the EOA matched, so the session is ready. A key-only record is not an account: the
                        // session is not marked ready for it (the gate stays G1; see NoKeyGate.gateOf). The rest of init goes back to the main thread.
                        else -> main.post { done() }
                    }
                }
            }
            is NativeWalletVault.State.NoKey -> {
                BeamioConetChatSignBroker.clearNativeSigner()
                // 0.2.28 follow-up (2026-11-20, (b)): migrateLegacy returns false at once on the main thread, so a NoKey
                // snapshot is not final while the legacy adoption is unsettled or in flight. init answers not_ready (retry), never no_key.
                if (!NativeWallet.isLegacyWalletAdoptionSettled() || NativeWallet.isLegacyWalletAdoptionInFlight()) {
                    Log.i(TAG, "not_ready reason=adoption_in_progress cmd=init")
                    scheduleSnapshotRefresh(ctx)
                    ack(reqId, false, error = NoKeyGate.NOT_READY)
                    return
                }
                // (option A): with no vault key and a plain store set of this account, the session is ready for it and the signer
                // takes its key. The answer stays no_key; a v3 set never adopts here (step (2)).
                val currentStore = try {
                    MnemonicSetStore(File(ctx.noBackupFilesDir, MnemonicSetStore.DIRECTORY)).current()
                } catch (_: Exception) {
                    MnemonicSetStore.Current.Unknown("store_unreadable")
                }
                var plainAdopted = false
                StoreSessionAdoption.plainAdoption(NativeWalletVault.State.NoKey, currentStore, eoa)?.let { adopt ->
                    try {
                        BeamioConetChatSignBroker.setNativeSigner(adopt.key)
                    } finally {
                        adopt.key.fill(0)
                    }
                    NativeSessionState.markReady(adopt.eoa)
                    plainAdopted = true
                }
                val view = StoreAccountView.of(currentStore, NativeSessionState.readyEoa())
                // A v3 set whose key this session holds gives the signer its key here (the passcode was accepted in this process).
                var v3KeyHeld = false
                if (view is StoreAccountView.View.V3 && view.unlocked && view.eoa.equals(eoa, ignoreCase = true)) {
                    val sessionKey = StoreKeyAdapter.sessionKey(currentStore)
                    if (sessionKey != null) {
                        try {
                            BeamioConetChatSignBroker.setNativeSigner(sessionKey)
                            v3KeyHeld = true
                        } finally {
                            sessionKey.fill(0)
                        }
                    }
                }
                // A store account whose session is ready completes init like a vault account (history store, listen, ready answer). A v3 account
                // that is not unlocked exists and needs the passcode; a store that cannot be read is unknown: not_ready, never no_key. 0.2.30: the
                // remaining no_key answer carries `result.reason = store_account` when the store names the account.
                when (StoreSessionAdoption.initStep(view, plainAdopted, v3KeyHeld)) {
                    StoreSessionAdoption.InitStep.FINISH -> done()
                    StoreSessionAdoption.InitStep.NOT_READY_PASSCODE -> notReadyAck(reqId, NoKeyGate.NOT_READY_PASSCODE_REQUIRED)
                    StoreSessionAdoption.InitStep.NOT_READY_UNREADABLE -> notReadyAck(reqId, NoKeyGate.NOT_READY_UNREADABLE)
                    StoreSessionAdoption.InitStep.NO_KEY_STORE_ACCOUNT -> ack(reqId, false, error = "no_key", reason = NoKeyGate.NO_KEY_REASON_STORE_ACCOUNT)
                    StoreSessionAdoption.InitStep.NO_KEY -> ack(reqId, false, error = "no_key")
                }
            }
            is NativeWalletVault.State.Locked -> {
                BeamioConetChatSignBroker.clearNativeSigner()
                notReadyAck(reqId, NoKeyGate.lockedReasonOf(known, vault))
            }
        }
    }

    /**
     * True when the stored PGP material cannot be read: the init answer then reports PGP as unknown (never absent). Read only. add6 (J753 ②):
     * the current account's group is read; with no current account the answer is unknown (true).
     */
    private fun pgpStoreUnreadable(ctx: Context): Boolean {
        val vaultState = try { NativeWallet.vault(ctx).snapshotState() } catch (_: Exception) { null }
        val account = when (val resolved = resolveWalletAccount(ctx, vaultState)) {
            is NoPageListenPolicy.WalletAccountResult.Available -> resolved.account.eoa
            is NoPageListenPolicy.WalletAccountResult.Refused -> return true
        }
        return try {
            BeamioChatPgpStore.loadForAccount(ctx, account) == null
        } catch (_: Exception) {
            true
        }
    }

    /** Resolve the same current-account gate used by no-page start from the supplied vault snapshot. */
    private fun resolveWalletAccount(
        ctx: Context,
        vaultState: NativeWalletVault.State?,
    ): NoPageListenPolicy.WalletAccountResult {
        val storeCurrent = if (vaultState is NativeWalletVault.State.NoKey) {
            try {
                MnemonicSetStore(File(ctx.noBackupFilesDir, MnemonicSetStore.DIRECTORY)).current()
            } catch (_: Exception) {
                MnemonicSetStore.Current.Unknown("store_unreadable")
            }
        } else {
            MnemonicSetStore.Current.Absent
        }
        val sessionReadyEoa = NativeSessionState.readyEoa()
        val sessionKeyVerified = hasVerifiedStoreSessionKey(storeCurrent, sessionReadyEoa)
        return NoPageListenPolicy.walletAccount(vaultState, storeCurrent, sessionReadyEoa, sessionKeyVerified)
    }

    private fun hasVerifiedStoreSessionKey(store: MnemonicSetStore.Current, sessionReadyEoa: String?): Boolean {
        val found = store as? MnemonicSetStore.Current.Found ?: return false
        if (found.kind != MnemonicSetStore.Kind.V3 || sessionReadyEoa.isNullOrBlank() ||
            !sessionReadyEoa.equals(found.eoa, ignoreCase = true)
        ) return false
        return try {
            StoreKeyAdapter.sessionKey(store)?.let { it.fill(0); true } ?: false
        } catch (_: Exception) {
            false
        }
    }

    private fun noPageListenStartDiagnostic(
        vaultState: NativeWalletVault.State?,
        store: MnemonicSetStore.Current,
        sessionReady: Boolean,
        diag: String,
    ): String {
        val detail = NoPageListenPolicy.diagnostic(vaultState, store, sessionReady, diag)
        return "no-page listen not started: $detail"
    }

    private fun finishInit(ctx: Context, reqId: Any, s: Session, attach: Boolean) {
        val verifiedGeneration = network.conet.chat.nativekey.AccountPointerEvents.establishVerifiedOwner(
            s.eoa, s.walletGeneration,
        )
        if (verifiedGeneration == null) {
            ack(reqId, false, error = NoKeyGate.NOT_READY)
            return
        }
        s.walletGeneration = verifiedGeneration
        run {
            val history = BeamioConetChatHistoryStore(
                eoa = s.eoa,
                chainId = s.chainId,
                conetRpcUrl = s.conetRpcUrl,
                ipfsBaseUrl = s.ipfsBaseUrl,
                ipfsWriteBaseUrl = s.ipfsWriteBaseUrl.ifBlank { null },
                apiBaseUrl = s.apiBaseUrl,
                registryAddress = s.chatIndexRegistryAddress,
                storageDir = java.io.File(ctx.filesDir, "conet-chat"),
                // Local-DB root from the wallet boundary (in-memory key only; no key -> the local store stays locked).
                dbRootProvider = { BeamioConetChatSignBroker.deriveLocalRoot(s.eoa, "default") },
                log = { level, msg ->
                    // Shape only (counts / short cid) — never plaintext or key material.
                    Log.i(TAG, msg)
                    // Routine history lines stay in logcat only. Forwarding each one to the page
                    // cost a bridge call plus console output per line (2026-11-11: 892 of 947
                    // page console lines were echoed [history] lines). Problems still reach it.
                    if (HistoryLogPolicy.reachesPage(level, msg)) {
                        emitEvent(JSONObject().put("type", "event:log").put("level", level).put("message", msg))
                    }
                },
            )
            history.onLocalEvent = { ev -> emitEvent(localEventJson(ev)) }
            // Key-judgement notes queued for this account are written once its history has adopted a head (CallKeyNotes).
            history.onHeadAdopted = {
                network.conet.chat.nativekey.CallKeyNotes.drainOnAdoption(ctx, s.eoa, network.conet.chat.nativekey.CallKeyNotes.sinkFor(history))
            }
            s.history?.destroy()
            s.history = history
            // Protocol item 4 (M1): the prewarm store is destroyed before the page store is prepared, so the two never open the same file.
            synchronized(lock) { s.cancelWarm() }
            // Enqueue independent wallet-signature history preparation before the init ack exposes
            // the session, so an immediate /chat historyRead queues behind it rather than failing.
            history.prepare { ok ->
                main.post { historyCore.onPrepared(s, ok) }
            }
            // Listen first: it must not wait on the (sign-dependent) history key derivation.
            emitEvent(InitReadyAnswer.payload(reqId, pgpStoreUnreadable(ctx)))
            if (attach) {
                Log.i(TAG, "page attached to the running listen pending=${s.pendingAcks.size}")
                if (listen.isRunning()) emitStatus("listening", "attached") else resumeListen()
                // K8: a page that takes the running listen back retries its unconfirmed stored copies at once.
                s.storedAck.retryNow()
                checkOwnRoute(ctx, s, "page attach")
                for ((hash, p) in s.pendingAcks.entries.toList()) {
                    emitInboundMessage(p.plaintext, p.from, hash, p.viaDomain, p.silentBusy)
                }
            } else {
                startListen(ctx, s)
            }
            if (s.deferAck) replayInbox(ctx, s)
        }
    }

    // ---- no-page start (call push) -----------------------------------------------------

    /**
     * Open the mailbox listen from the stored identity, without the page: a call
     * push woke the app. Messages are handed to [nativeObserver] and kept
     * unconfirmed (no mailbox ACK) until the page starts and stores them. When a
     * session already exists it is only resumed. Returns false when no stored
     * identity can listen (no wallet key, PGP key, route key or roster).
     */
    fun startFromStore(context: Context, reason: String): Boolean {
        val started = startFromStoreInner(context, reason, network.conet.chat.nativekey.StartTrigger.of(reason))
        if (!started && currentSession() == null) main.post { historyCore.onStartFromStoreFailed() }
        // Protocol item 4: the prewarm is considered once the start has answered; it never changes the result.
        if (started) currentSession()?.let { kickWarmGuarded(context.applicationContext, it) }
        return started
    }

    private fun startFromStoreInner(
        context: Context,
        reason: String,
        trigger: network.conet.chat.nativekey.StartTrigger,
        retry: Boolean = false,
    ): Boolean {
        val ctx = context.applicationContext
        val ownerGenerationAtStart = network.conet.chat.nativekey.AccountPointerEvents.generation()
        appContext = ctx
        VoiceV4Wire.bindContext(ctx)
        installSignAbsentAnswer(ctx)
        ensurePreread(ctx, "startFromStore")
        val existing = currentSession()
        if (existing != null) {
            if (!sessionOwnsWallet(existing)) {
                // A session of another account is stale (r2 M4). The wake never replaces it; a shell start does, under the lock check.
                if (trigger == network.conet.chat.nativekey.StartTrigger.WAKE) return false
                when (clearStaleSession(existing)) {
                    network.conet.chat.nativekey.StaleSession.Verdict.CLEAR -> Log.i(TAG, "stale session of another account replaced ($reason)")
                    network.conet.chat.nativekey.StaleSession.Verdict.CHANGED ->
                        return if (retry) false else startFromStoreInner(context, reason, trigger, retry = true)
                    network.conet.chat.nativekey.StaleSession.Verdict.KEEP -> return false
                }
            } else if (existing.noPagePending) {
                // A pending session is re-read and armed from fresh material; the wake, the shell and the page do not start its listen directly.
                Log.i(TAG, "pending no-page session re-armed ($reason)")
                armIfReady(ctx, existing)
                return true
            } else {
                // G2 (lock only, no semantic change): the owned-branch check and the act that follows run under the module lock.
                synchronized(lock) {
                    if (listen.isRunning() && !listenConnected) {
                        // Reconnecting (e.g. the network was blocked in the background):
                        // retry now instead of waiting out the backoff.
                        Log.i(TAG, "listen not connected; retrying now for $reason")
                        startListen(ctx, existing)
                        return true
                    }
                    if (listen.isRunning()) return true
                    // As 89c76652: an owner check that fails here falls through to the creation path, not to resume.
                    if (sessionOwnsWallet(existing)) {
                        Log.i(TAG, "listen resumed for $reason")
                        // Paused by the page in the background: pause again after the call.
                        main.post {
                            pauseOwed = true
                            postIdleCheck()
                        }
                        listen.resume(ctx, existing, onStatus = listenStatus(existing), onInbound = { p, h, v, a -> handleInbound(existing, p, h, v, a) })
                        return true
                    }
                }
            }
        }
        // An unreadable stored state is unknown: nothing is adopted and the listen does not start (25.52Y.84).
        // 2026-11-20 (G-LR-2): the legacy report reader is injected here, before any adoption; the reader itself stays at this site.
        NativeWallet.legacyReportReader = { legacyReportOf(it) }
        runCatching {
            NativeWallet.migrateLegacy(ctx)
            NativeWallet.migrateLegacyPgp(ctx)
        }.onFailure {
            Log.w(TAG, "legacy adoption unknown; listen not started: ${it.javaClass.simpleName}")
            return false
        }
        val vault = NativeWallet.vault(ctx)
        val vaultState: NativeWalletVault.State? = try { vault.state() } catch (_: Exception) { null }
        val storeCurrent = if (vaultState is NativeWalletVault.State.NoKey) {
            try {
                MnemonicSetStore(File(ctx.noBackupFilesDir, MnemonicSetStore.DIRECTORY)).current()
            } catch (_: Exception) {
                MnemonicSetStore.Current.Unknown("store_unreadable")
            }
        } else {
            MnemonicSetStore.Current.Absent
        }
        val sessionReadyEoa = NativeSessionState.readyEoa()
        val sessionKeyVerified = hasVerifiedStoreSessionKey(storeCurrent, sessionReadyEoa)
        val wallet = NoPageListenPolicy.walletAccount(vaultState, storeCurrent, sessionReadyEoa, sessionKeyVerified)
        val listenAccount = when (wallet) {
            is NoPageListenPolicy.WalletAccountResult.Available -> wallet.account.eoa
            is NoPageListenPolicy.WalletAccountResult.Refused -> {
                Log.w(TAG, noPageListenStartDiagnostic(vaultState, storeCurrent, sessionReadyEoa != null, wallet.diag))
                return false
            }
        }
        // J753 ②: read only this account group, and only after the wallet gate returns an account.
        val pgp = try { BeamioChatPgpStore.loadForAccount(ctx, listenAccount) } catch (_: IOException) { null }
        val pgpReady = try {
            NativeWallet.pgp(ctx).state() is NativePgpVault.State.Ready
        } catch (_: Exception) {
            Log.w(TAG, noPageListenStartDiagnostic(vaultState, storeCurrent, sessionReadyEoa != null, "pgp_vault_unreadable"))
            return false
        }
        // PGP readiness and wallet source share the same resolved account; v3 additionally requires a verified in-session key.
        val decision = NoPageListenPolicy.decide(
            vault = vaultState,
            store = storeCurrent,
            pgpVaultReady = pgpReady,
            pgpStoreHasPrivate = LegacyPgpReader.shippedArmor(ctx) != null,
            pgpStoreEoa = pgp?.eoa,
            pgpStorePresent = pgp != null,
            routePublicPresent = pgp?.hasRoutePublic == true,
            sessionReadyEoa = sessionReadyEoa,
            sessionKeyVerified = sessionKeyVerified,
            // Only a shell start may create a pending session; the wake keeps the complete-start decision (r2 R2-2, R2-11).
            allowPending = trigger != network.conet.chat.nativekey.StartTrigger.WAKE,
        )
        val (walletEoa, source) = when (decision) {
            is NoPageListenPolicy.Decision.Start -> decision.eoa to decision.source
            is NoPageListenPolicy.Decision.Pending -> decision.eoa to decision.source
            is NoPageListenPolicy.Decision.Refuse -> {
                Log.w(TAG, noPageListenStartDiagnostic(vaultState, storeCurrent, sessionReadyEoa != null, decision.diag))
                return false
            }
        }
        val pendingDecision = decision as? NoPageListenPolicy.Decision.Pending
        // A complete start needs the published store (decide() refuses without it); a pending session takes what the store has, if anything.
        if (pendingDecision == null && pgp == null) {
            Log.w(TAG, noPageListenStartDiagnostic(vaultState, storeCurrent, sessionReadyEoa != null, "pgp_store_missing"))
            return false
        }
        // Only stored nodes that carry a PGP key can be entries. A complete start needs them; a pending session waits for them.
        val rosterNodes = BeamioChatPgpStore.noPageRoster(BeamioChatPgpStore.loadSiNodes(ctx))
        if (rosterNodes == null && pendingDecision == null) {
            Log.w(TAG, "no-page listen: no stored node has a PGP key ($reason); open the app once to refresh the roster")
            return false
        }
        val walletKey: ByteArray = when (source) {
            NoPageListenPolicy.WalletSource.VAULT -> vault.unlock()
            NoPageListenPolicy.WalletSource.STORE_PLAIN -> StoreKeyAdapter.plainKey(storeCurrent)
            NoPageListenPolicy.WalletSource.STORE_SESSION -> StoreKeyAdapter.sessionKey(storeCurrent)
        } ?: run {
            Log.w(TAG, noPageListenStartDiagnostic(vaultState, storeCurrent, sessionReadyEoa != null, "wallet_key_unavailable"))
            return false
        }
        // The unlocked key is copied for the page-ready callback and the local buffer is zeroed at once; the copy is zeroed after it is handed
        // to the sign broker (or when this listen does not start).
        val heldKey = walletKey.copyOf()
        walletKey.fill(0)
        val verifiedGeneration = network.conet.chat.nativekey.AccountPointerEvents.establishVerifiedOwner(
            walletEoa, ownerGenerationAtStart,
        ) ?: run {
            heldKey.fill(0)
            Log.w(TAG, noPageListenStartDiagnostic(vaultState, storeCurrent, sessionReadyEoa != null, "owner_generation_changed"))
            return false
        }
        // The published store's fields: a complete start takes them as before; a pending session takes them only under the r2 M1 rule
        // (its own account and a readable PGP private key), and otherwise leaves the route to the account-bound sources.
        val storeFields = pgp.takeIf { pendingDecision?.adoptStore ?: true }
        if (pendingDecision != null && !pendingDecision.adoptStore) {
            // The published store is not adopted; only the non-secret readiness flag is logged.
            Log.i(TAG, "pending session: published PGP store not adopted (pgpVaultReady=$pgpReady) ($reason)")
        }
        val s = Session().apply {
            eoa = walletEoa
            walletGeneration = verifiedGeneration
            pgpPublicKeyArmored = storeFields?.publicKeyArmor.orEmpty()
            ownRouteArmoredPublicKey = storeFields?.takeIf { it.hasRoutePublic }?.routePublicKeyArmor.orEmpty()
            mailboxIp = storeFields?.mailboxIp.orEmpty()
            this.nodes = rosterNodes?.map { Node(it.ip, it.domain, it.region, it.armoredPublicKey) } ?: emptyList()
            deferAck = true
            noPagePending = pendingDecision != null
            pendingKeySource = if (pendingDecision != null) source else null
            warmAllowed = trigger != network.conet.chat.nativekey.StartTrigger.WAKE
        }
        synchronized(lock) {
            if (session != null) {
                heldKey.fill(0)
                return true
            }
            session = s
            main.post { historyParking.adoptOwner(s); drainParkedHistory() }
        }
        network.conet.chat.nativekey.FirstIdentityEvents.flush()
        val host = BeamioOpenPgpHost.shared(ctx)
        if (pendingDecision == null) {
            Log.i(TAG, "no-page listen starting for $reason")
            host.ensureReady { ok ->
                if (!ok || currentSession() !== s) {
                    heldKey.fill(0)
                    return@ensureReady
                }
                BeamioConetChatSignBroker.setNativeSigner(heldKey)
                heldKey.fill(0)
                s.signerReady = true
                startListen(ctx, s)
                kickWarmGuarded(ctx, s)
            }
        } else {
            // The PGP material or the roster is not complete: the signer is given now, and the listen starts only through armIfReady.
            Log.i(TAG, "no-page listen pending for $reason: ${pendingDecision.missing}")
            s.signerInFlight = true
            network.conet.chat.nativekey.VaultWarmUp.start(ctx, kpgpTriggerFor(ctx))
            host.ensureReady { ok -> installSignerForPending(ctx, s, heldKey, ok) }
        }
        main.post {
            pauseOwed = true
            postIdleCheck()
        }
        return true
    }

    // ---- no-page pending session (r2 B; M1 to M4) -------------------------------------------

    /** The material a pending session is armed from. */
    private class PendingMaterials(
        val publicArmor: String,
        val route: String,
        val mailboxIp: String,
        val nodes: List<Node>,
    )

    /**
     * Any thread, disk reads only. The published store is used under the r2 M1 rule (its own account and a readable PGP private key); the
     * route falls back to the one this process recorded for the account after a verified registration; the roster is the stored one.
     */
    private fun readPendingMaterials(ctx: Context, eoa: String): PendingMaterials {
        // add6 (J753 ②): the store is the group of [eoa], the account these materials belong to (not the single legacy slot).
        val pgp = try { BeamioChatPgpStore.loadForAccount(ctx, eoa) } catch (_: IOException) { null }
        val pgpVaultReady = try {
            NativeWallet.pgp(ctx).state() is NativePgpVault.State.Ready
        } catch (_: Exception) {
            false
        }
        val rows = try { BeamioChatPgpStore.loadSiNodes(ctx) } catch (_: Exception) { emptyList() }
        val roster = BeamioChatPgpStore.noPageRoster(rows)
        val adopt = pgp != null && NoPageListenPolicy.storeAdoptable(
            eoa, pgpVaultReady, LegacyPgpReader.shippedArmor(ctx) != null, pgp.eoa,
        )
        val fields = pgp.takeIf { adopt }
        val storeRoute = fields?.takeIf { it.hasRoutePublic }?.routePublicKeyArmor.orEmpty()
        return PendingMaterials(
            publicArmor = fields?.publicKeyArmor.orEmpty(),
            route = storeRoute.ifEmpty { accountBoundRoute(eoa, rows) },
            mailboxIp = fields?.mailboxIp.orEmpty(),
            nodes = roster?.map { Node(it.ip, it.domain, it.region, it.armoredPublicKey) }.orEmpty(),
        )
    }

    /** The route this process recorded for [eoa] from a verified registration, passed through the same check the route refresh uses. */
    private fun accountBoundRoute(eoa: String, rows: List<BeamioChatPgpStore.SiNode>): String {
        val roster = rows.map { it.domain to it.armoredPublicKey }
        val routeArmor = network.conet.chat.nativekey.FirstIdentityRegistered.routeArmor(eoa, roster) ?: return ""
        return SessionRouteRefresh.verifiedRouteForSession(
            sessionEoa = eoa, activeSessionEoa = eoa, registeredEoa = eoa, routeArmor = routeArmor,
        ).orEmpty()
    }

    /** The wallet key from the source a pending session was created with (r2 M2). Null when it is not readable now. */
    private fun readWalletKeyFor(ctx: Context, source: NoPageListenPolicy.WalletSource?): ByteArray? {
        if (source == null) return null
        val storeCurrent = try {
            MnemonicSetStore(File(ctx.noBackupFilesDir, MnemonicSetStore.DIRECTORY)).current()
        } catch (_: Exception) {
            MnemonicSetStore.Current.Unknown("store_unreadable")
        }
        return when (source) {
            NoPageListenPolicy.WalletSource.VAULT -> NativeWallet.vault(ctx).unlock()
            NoPageListenPolicy.WalletSource.STORE_PLAIN -> StoreKeyAdapter.plainKey(storeCurrent)
            NoPageListenPolicy.WalletSource.STORE_SESSION -> StoreKeyAdapter.sessionKey(storeCurrent)
        }
    }

    /**
     * Any thread. The stale session of another account (r2 M4): cleared only when, under the lock, it is still the same session and still does not
     * own the wallet. Its voice state is cleared under the same lock, and only on that CLEAR verdict (G1).
     */
    private fun clearStaleSession(existing: Session): StaleSession.Verdict {
        return synchronized(lock) {
            val verdict = StaleSession.verdict(stillCurrent = session === existing, owns = sessionOwnsWallet(existing))
            if (verdict == StaleSession.Verdict.CLEAR) {
                // G1: the old account's voice state is cleared here, under the lock, only once the verdict is CLEAR
                // (still the same session and not owning the wallet). A KEEP or CHANGED verdict leaves it untouched.
                network.conet.chat.nativekey.VoiceEphemeral.clearAll()
                VoiceV4CallStage.clear()
                listen.stop()
                existing.clearReceiptState()
                existing.history?.destroy()
                existing.destroyed = true
                main.post { historyCore.onOwnerReplaced(existing) }
                session = null
            }
            verdict
        }
    }

    /**
     * Any thread. Arms a pending session from fresh material (r2 M3): the disk is read here, the session is touched on the main thread. A session
     * without its signer gets one here (r2 M2), so a failed first attempt does not leave it stuck. A complete session is not affected.
     */
    private fun armIfReady(ctx: Context, s: Session) {
        if (!s.noPagePending) return
        io.execute {
            val material = try { readPendingMaterials(ctx, s.eoa) } catch (_: Exception) { null }
            provideSignerForPending(ctx, s)
            main.post {
                material?.let { applyPendingMaterials(s, it) }
                startPendingIfReady(ctx, s)
            }
        }
    }

    /** Main thread. Fills the fields the pending session still lacks; a field already set is not replaced. */
    private fun applyPendingMaterials(s: Session, m: PendingMaterials) {
        if (s.nodes.isEmpty() && m.nodes.isNotEmpty()) s.nodes = m.nodes
        if (s.ownRouteArmoredPublicKey.isEmpty() && m.route.isNotEmpty()) s.ownRouteArmoredPublicKey = m.route
        if (s.mailboxIp.isEmpty() && m.mailboxIp.isNotEmpty()) s.mailboxIp = m.mailboxIp
        if (s.pgpPublicKeyArmored.isEmpty() && m.publicArmor.isNotEmpty()) s.pgpPublicKeyArmored = m.publicArmor
    }

    /**
     * Main thread. The one place a pending session's listen is started (S3). The mark is cleared before the start; when the owner changed and the
     * start was skipped, the mark is put back so the session is not left as a running-looking, silent one.
     */
    private fun startPendingIfReady(ctx: Context, s: Session) {
        when (PendingArm.decide(
            isCurrent = currentSession() === s,
            pending = s.noPagePending,
            owns = sessionOwnsWallet(s),
            listenActive = listen.isActive(),
            signerReady = s.signerReady,
            canListen = PendingArm.canListen(s.ownRouteArmoredPublicKey, s.nodes.size),
        )) {
            PendingArm.Action.NONE -> Unit
            PendingArm.Action.WAIT -> checkPendingIdentity(ctx, s)
            PendingArm.Action.CLEAR_PENDING -> s.noPagePending = false
            PendingArm.Action.START -> {
                s.noPagePending = false
                startListen(ctx, s)
                if (!sessionOwnsWallet(s)) s.noPagePending = true
            }
        }
    }

    private fun checkPendingIdentity(ctx: Context, s: Session) {
        if (s.identityCheckClaimed || !s.noPagePending) return
        val facts = publicIdentityFacts(ctx) ?: return
        if (facts.kind != network.conet.chat.nativekey.PublicIdentitySnapshot.Kind.READY || facts.account != s.eoa) return
        val fingerprint = facts.fingerprint?.takeIf { it.isNotBlank() } ?: return
        val keyId = facts.keyId?.takeIf { it.isNotBlank() } ?: return
        val signature = facts.signature
        val owner = s.eoa
        val generation = s.walletGeneration
        val roster = s.nodes
        if (!pendingIdentityStillCurrent(ctx, s, owner, generation, roster, fingerprint, keyId, signature)) return
        s.identityCheckClaimed = true
        io.execute {
            if (!s.noPagePending || !sessionOwnsWallet(s)) return@execute
            val read = try {
                network.conet.chat.nativekey.ProductionIdentityRead.read(owner)
            } catch (e: Exception) {
                network.conet.chat.nativekey.ChainIdentityRead.Unknown
            }
            main.post {
                if (!pendingIdentityStillCurrent(ctx, s, owner, generation, roster, fingerprint, keyId, signature)) return@post
                val candidates = roster.map { PendingArm.RouteCandidate(it.domain, it.armoredPublicKey, it.ip) }
                val outcome = PendingArm.matchIdentity(read, fingerprint, keyId, candidates) { armor ->
                    runCatching { BeamioOwnRouteCheck.routeKeyId(armor) }.getOrNull()
                }
                if (outcome !is PendingArm.IdentityOutcome.Verified) return@post
                val node = roster[outcome.nodeIndex]
                s.ownRouteArmoredPublicKey = node.armoredPublicKey
                s.mailboxIp = node.ip
                startPendingIfReady(ctx, s)
            }
        }
    }

    private fun pendingIdentityStillCurrent(
        ctx: Context,
        s: Session,
        owner: String,
        generation: Long,
        roster: List<*>,
        fingerprint: String,
        keyId: String,
        signature: String,
    ): Boolean {
        if (currentSession() !== s || s.destroyed || !sessionOwnsWallet(s)) return false
        if (s.eoa != owner || s.walletGeneration != generation || s.nodes !== roster) return false
        if (!s.noPagePending || !s.signerReady || listen.isActive()) return false
        if (s.ownRouteArmoredPublicKey.isNotEmpty() || s.nodes.isEmpty()) return false
        val now = publicIdentityFacts(ctx) ?: return false
        return now.kind == network.conet.chat.nativekey.PublicIdentitySnapshot.Kind.READY &&
            now.account == owner && now.fingerprint == fingerprint &&
            now.keyId == keyId && now.signature == signature
    }

    /**
     * Any thread. Gives a pending session its signer when it has none and no attempt is under way (r2 M2). The key is read off the lock; the claim
     * of the attempt is made under the lock.
     */
    private fun provideSignerForPending(ctx: Context, s: Session) {
        val claimed = synchronized(lock) {
            if (session !== s || s.signerReady || s.signerInFlight) {
                false
            } else {
                s.signerInFlight = true
                true
            }
        }
        if (!claimed) return
        val key = try { readWalletKeyFor(ctx, s.pendingKeySource) } catch (_: Exception) { null }
        if (key == null) {
            s.signerInFlight = false
            return
        }
        // The key belongs to the account the session owns; a session that lost its owner meanwhile gets no signer (F2).
        if (!sessionOwnsWallet(s)) {
            key.fill(0)
            s.signerInFlight = false
            return
        }
        val heldKey = key.copyOf()
        key.fill(0)
        BeamioOpenPgpHost.shared(ctx).ensureReady { ok -> installSignerForPending(ctx, s, heldKey, ok) }
    }

    /** Any thread. The host's answer to a pending session's signer request. The key copy is zeroed in every branch. */
    private fun installSignerForPending(ctx: Context, s: Session, heldKey: ByteArray, ok: Boolean) {
        if (!ok || currentSession() !== s || !sessionOwnsWallet(s)) {
            heldKey.fill(0)
            s.signerInFlight = false
            return
        }
        BeamioConetChatSignBroker.setNativeSigner(heldKey)
        heldKey.fill(0)
        s.signerReady = true
        s.signerInFlight = false
        kickWarmGuarded(ctx, s)
        armIfReady(ctx, s)
    }

    /** Any thread, after a verified registration of [eoa] (the route refresh, or the submit): a pending session of that account is armed (M3). */
    private fun kickPendingSession(ctx: Context, eoa: String) {
        val s = currentSession() ?: return
        if (s.noPagePending && s.eoa.equals(eoa, ignoreCase = true)) armIfReady(ctx, s)
    }

    /** Any thread, after the stored roster was refreshed (the guardian watch, P5): a pending session is armed from the new roster. */
    private fun kickPendingForRoster(ctx: Context) {
        val s = currentSession() ?: return
        if (s.noPagePending) armIfReady(ctx, s)
    }

    // ---- background pause vs. calls ------------------------------------------------------

    /** Main thread. */
    private fun requestPause() {
        if (keepListenWhile?.invoke() == true) {
            Log.i(TAG, "pause deferred: call in progress")
            pauseOwed = true
            postIdleCheck()
            return
        }
        if (!BeamioListenPolicy.pauseApplies(lifecycleKnown, appInForeground, callInProgress = false)) {
            // The app is in the foreground: it keeps its listen.
            Log.i(TAG, "pause skipped: app in the foreground")
            pauseOwed = false
            return
        }
        pauseOwed = false
        listen.pause()
        emitEvent(JSONObject().put("type", "event:status").put("payload", statusPayload("idle", "paused")))
    }

    /** Main thread. */
    private fun postIdleCheck() {
        if (idleCheckPosted) return
        idleCheckPosted = true
        main.postDelayed({
            idleCheckPosted = false
            if (!pauseOwed) return@postDelayed
            if (keepListenWhile?.invoke() == true) {
                postIdleCheck()
            } else {
                Log.i(TAG, "call over; owed pause applied")
                requestPause()
            }
        }, IDLE_CHECK_MS)
    }

    // ---- app foreground / background (shell) --------------------------------------------

    /** The shell reports the app state ([appForeground] / [appBackground]). Main thread. */
    private var lifecycleKnown = false
    private var appInForeground = true
    /** How long the listen stays after the app goes to the background (a call may be starting). */
    private const val BACKGROUND_GRACE_MS = IDLE_CHECK_MS

    /**
     * Shell: the app went to the background. The app does not run there: the
     * listen is paused after a short grace (a call push or dial may be starting),
     * or when the call that rings / is up ends. Nothing retries while paused.
     */
    fun appBackground(reason: String = "background") {
        main.post {
            lifecycleKnown = true
            if (!appInForeground) return@post
            appInForeground = false
            if (currentSession() == null) return@post
            Log.i(TAG, "app in the background ($reason); listen pauses in ${BACKGROUND_GRACE_MS / 1000}s unless a call needs it")
            pauseOwed = true
            postIdleCheck()
        }
    }

    /**
     * Shell: the app came to the foreground. Reconnect now: resume a paused
     * listen, cut a retry wait short, or reopen a listen the mailbox has been
     * quiet on for 45 s (it may have died while the app was frozen).
     */
    fun appForeground(context: Context, reason: String = "foreground") {
        val ctx = context.applicationContext
        if (appContext == null) appContext = ctx
        VoiceV4Wire.bindContext(ctx)
        ensurePreread(ctx, "foreground")
        main.post {
            lifecycleKnown = true
            appInForeground = true
            pauseOwed = false
            // G2 (lock only, no semantic change): the foreground check and the act that follows run under the module lock.
            synchronized(lock) {
                val s = currentSession() ?: return@post
                if (!sessionOwnsWallet(s)) return@post
                ensureNetworkWatch(ctx)
                when {
                    // A pending session is armed from fresh material, never resumed here (r2 B1). This re-evaluates the existing session only.
                    s.noPagePending -> armIfReady(ctx, s)
                    !listen.isRunning() -> {
                        Log.i(TAG, "app in the foreground ($reason); listen resumed")
                        listen.resume(ctx, s, onStatus = listenStatus(s), onInbound = { p, h, v, a -> handleInbound(s, p, h, v, a) })
                    }
                    !listenConnected -> {
                        Log.i(TAG, "app in the foreground ($reason); retrying the listen now")
                        listen.retryNow()
                    }
                    else -> resumeListen()
                }
            }
            currentSession()?.let { kickWarmGuarded(ctx, it) }
        }
    }

    @Volatile private var networkWatchOn = false

    /**
     * Retry at once when a network comes up, instead of waiting out the backoff.
     * Has an effect only while the listen runs and is not connected (never while
     * paused in the background).
     */
    private fun ensureNetworkWatch(ctx: Context) {
        if (networkWatchOn) return
        networkWatchOn = true
        try {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager ?: return
            cm.registerDefaultNetworkCallback(object : android.net.ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: android.net.Network) {
                    if (listen.isRunning() && !listenConnected) {
                        Log.i(TAG, "network available; retrying the listen now")
                        listen.retryNow()
                    }
                    kickOwnRouteCheck()
                }
            })
        } catch (e: Exception) {
            // No ACCESS_NETWORK_STATE: the backoff alone applies.
            Log.w(TAG, "network watch unavailable: ${e.javaClass.simpleName}")
        }
    }

    /**
     * Logout / wallet removed or switched: stop and forget the stored keys.
     *
     * The migration's M and N are removed only after the recovery check of r3av §25.52C.3. The check may read the chain, so it
     * runs on the worker. A refusal (`unregister_refused`) removes nothing and keeps the session. L, the legacy PGP copy, is kept
     * in every case: the migration never removes it, and the rule asks that clearIdentity not remove it before the check.
     */
    private fun clearIdentity(reqId: Any) {
        val ctx = appContext
        if (ctx == null) {
            ack(reqId, false, error = IdentityClearCode.CLEAR_INCOMPLETE)
            return
        }
        pgpMigrateWorker.execute {
            // A clear drops every cached public identity before it acts (the file signature would also catch it).
            network.conet.chat.nativekey.PublicIdentitySnapshot.invalidateAll()
            // The same for the PGP store's public material in memory. Its files are kept.
            BeamioChatPgpStore.invalidateCache()
            // And for the opened decryption key, before the clear acts.
            network.conet.chat.nativekey.InboundKeyCache.invalidate()
            // (1a), 25.52PY.8 第 1 项: the C.3 check runs when an account exists. `unregister` checks N and M (§25.52I.8). Anything but `ok`
            // removes nothing.
            // (1a) to (1c) and (2) to (8), PY.8 and PY.12: the refusals come before any write (identityClear). A storage error is a code, never
            // ok (PY.3).
            // An unknown snapshot is not "no account": the clear must not run on a state it cannot determine (25.52Y.75, 25.52CS.2).
            if (NativeWallet.vault(ctx).snapshotState() == null) {
                scheduleSnapshotRefresh(ctx)
                main.post { finishClearIdentity(reqId, IdentityClearCode.CLEAR_INCOMPLETE) }
                return@execute
            }
            val eoa = recoveryAccountOf(ctx)
            val clearer = identityClear(ctx, eoa)
            val code = runCatching { clearer.clear() }.getOrElse { IdentityClearCode.CLEAR_INCOMPLETE }
            val reason = clearer.refusalReason
            // The SDK's contact key pins of this account (callkeys_v1) go with the identity, unless the clear was refused.
            if (code != IdentityClearCode.UNREGISTER_REFUSED && eoa != null) {
                network.conet.chat.nativekey.CallKeyStore(File(ctx.noBackupFilesDir, network.conet.chat.nativekey.CallKeyStore.DIRECTORY)).clear(eoa)
                network.conet.chat.nativekey.CallKeyJudgeFlow.shared.forget(eoa)
            }
            main.post { finishClearIdentity(reqId, code, reason) }
        }
    }

    /**
     * Reports the identity clear. The session stops for every outcome except `unregister_refused`, which removes nothing and keeps the
     * session (§25.52I.8, PY.9). Only `ok` is a success; `clear_incomplete` is returned with no value.
     */
    private fun finishClearIdentity(reqId: Any, code: String, reason: String? = null) {
        network.conet.chat.nativekey.PublicIdentitySnapshot.invalidateAll()
        if (code != IdentityClearCode.UNREGISTER_REFUSED) {
            network.conet.chat.nativekey.AccountPointerEvents.notifyChanged(null)
            NativeSessionState.reset()
            destroy()
            // Identity clear ends the page session, its history keys and voiceSessions (A1: a UI lock does not; an identity clear does).
            endPageSession()
            BeamioConetChatSignBroker.clearNativeSigner()
            // Identity clear ends the voice temporary keys and the incoming-call listen (a page destroy is a lock and
            // keeps both: a locked account still receives and recognises a call).
            VoiceChannelKeys.clear()
            listen.stop()
        }
        Log.i(TAG, "identity clear result=$code")
        if (code == IdentityClearCode.OK) {
            val kept = appContext?.let { keptPublishedCount(it) } ?: 0
            ack(reqId, true, result = JSONObject().put("ok", true).put("keptPublished", kept))
        } else {
            // The unregister refusal carries its closed reason as a top-level field (PROTOCOL-unregister-refused-reason-field); the error code is unchanged.
            val payload = JSONObject().put("type", "ack").put("reqId", reqId).put("ok", false).put("error", code)
            if (code == IdentityClearCode.UNREGISTER_REFUSED && reason != null) payload.put("reason", reason)
            emitEvent(payload)
        }
    }

    /**
     * The erase of the identity over the app's stores (25.52PY.8). Page records and the device flags share the no-backup
     * directory `page_record_v1` (the same directory as ShellRecord's flagsOf). The native PGP record and L are not erased.
     */
    private fun identityClear(ctx: Context, eoa: String?): IdentityClear {
        val page = pageRecordFiles(ctx)
        val flags = ClearFlagFiles(page)
        val vaultFiles = NativeWallet.migrationFiles(ctx)
        fun holds(): Boolean? = holdsWallet(ctx, vaultFiles, page)
        // (1a): N and M, the migration's own check, with no removal (PY.8 第 1 项).
        val migrationCheck = {
            eoa == null || runCatching { BeamioPgpMigrationImport.clearCheck(ctx, eoa, false).code == MigrationCode.OK }
                .getOrDefault(false)
        }
        // (1c): a native PGP record needs a recovery source, L, P readable, or a chain backup (PY.12). With no account there is no such
        // source, so a record left in the vault refuses the clear.
        val pgpRecordPresent = { NativeWallet.migrationNames(ctx).any { it.startsWith("pgp.v1.") } }
        val pgpSourceAvailable = {
            eoa != null && runCatching { BeamioPgpMigrationImport.clearCheck(ctx, eoa, true).code == MigrationCode.OK }
                .getOrDefault(false)
        }
        // (1b), PY.10 and r3rq: the flag of the account whose W is held. With no account, W cannot be attributed, so it is not confirmed (fail closed).
        val backupConfirmed = { eoa != null && flags.recoveryBackupConfirmed(eoa) }
        return IdentityClear(
            flags = flags,
            backupConfirmed = backupConfirmed,
            migrationCheck = migrationCheck,
            pgpRecordPresent = pgpRecordPresent,
            pgpSourceAvailable = pgpSourceAvailable,
            holdsWallet = { holds() },
            eraseWallet = {
                // (3), PY.8 第 1 项 (3) and r3qy: the migration records (M, N, lastCode) come first, and W is removed only after they all
                // succeeded (M.2). The native PGP envelopes do not depend on that order. If the migration records fail, no W is removed and the
                // backup flag stays, so the redo can finish the records first. Every step that runs is attempted.
                // B5: the migration records are kept; this clear removes none of them.
                val migrationRecordsOk = true
                val nativePgpOk = NativeWallet.migrationNames(ctx).filter { it.startsWith("pgp.v1.") }
                    .map { eraseChecked(vaultFiles, it) }.all { it }
                if (!migrationRecordsOk) {
                    false
                } else {
                    // add7 (J763): the vault (native_wallet_v1, MNEM) is kept by the identity clear; it is never forgotten here.
                    val vaultOk = true
                    // add7: this account's own page files only. A name that cannot be attributed to the account is kept.
                    val pagesOk = page.names().filter { !isFlagFile(it) && pageOwnedBy(it, eoa) }.map { eraseChecked(page, it) }.all { it }
                    // 2026-11-22: the shipped wallet key (BeamioChatWalletKeyStore) is never removed by the identity clear; it is kept as it is.
                    val keystoreOk = true
                    // B4: the published PGP store (BeamioChatPgpStore, every key including the private armor) is never removed here.
                    val pgpOk = true
                    // B5: the migration wallet is kept; this clear removes none of it.
                    val migrationWalletOk = true
                    // add7: the recovery-backup flags go with W (PY.10/PY.11), and W is kept by this clear, so no flag is erased here. A failure of the
                    // page files or the PGP envelopes still makes step (3) incomplete; the redo completes those deletions.
                    val wOk = vaultOk && pagesOk && keystoreOk && migrationWalletOk
                    wOk && pgpOk && nativePgpOk
                }
            },
            // B6: the inbox (conet_chat_inbox_v1.json, a published file) is not removed by the identity clear.
            eraseInbox = { true },
            // (5): the reported legacy value is `absent`, only after the wallet and the inbox are erased and no W remains (Y.19 第 10 项).
            // L is kept by design; the unreadable marker (T.5) is not touched here.
            reportLegacyAbsent = { flags.writeLegacyReport(legacyStoreState(ctx)) },
            // (6): the account pointer and its address, the last deletion.
            clearPointer = {
                val pointerOk = eraseChecked(page, DeviceFlagFiles.POINTER)
                val addressOk = eraseChecked(page, DeviceFlagFiles.ADDRESS)
                pointerOk && addressOk
            },
            // The identity_cleared markers (page and store), written by the redo; both must succeed.
            markCleared = {
                ClearFlagFiles(page).setIdentityCleared() &&
                    MnemonicSetStore(File(ctx.noBackupFilesDir, MnemonicSetStore.DIRECTORY)).markIdentityCleared()
            },
            currentEoa = eoa,
            redoSafe = { owner -> redoScopeSafeFor(ctx, owner, page) },
        )
    }

    /** G0 plan B: the reads of the automatic finish's scope, then [redoScopeSafe]. Any read failure is null (nothing is deleted). */
    private fun redoScopeSafeFor(ctx: Context, owner: PendingOwner, page: AndroidVaultFiles): Boolean? = redoScopeSafeReading(
        owner,
        RedoScopeReads(
            pgpNames = { NativeWallet.migrationNames(ctx).filter { it.startsWith("pgp.v1.") } },
            setCurrent = { MnemonicSetStore(File(ctx.noBackupFilesDir, MnemonicSetStore.DIRECTORY)).current() },
            pointer = {
                try {
                    val raw = page.read(DeviceFlagFiles.ADDRESS)?.toString(Charsets.UTF_8)?.trim()
                    when {
                        raw != null && ShellRecordAccounts.isAddress(raw) -> PointerRead.At(raw.lowercase())
                        raw != null -> PointerRead.Unreadable
                        page.exists(DeviceFlagFiles.POINTER) -> PointerRead.Unreadable
                        else -> PointerRead.None
                    }
                } catch (_: Exception) {
                    PointerRead.Unreadable
                }
            },
            chatReadable = { BeamioConetChatInboxStore.list(ctx) },
        ),
    )

    /** True while the last redo failed (clear_incomplete): wallet and identity commands answer not_ready until a redo succeeds (r3rh). */
    @Volatile
    private var clearRedoBlocked = false

    /** One redo at a time (F9a): the command thread and the scheduled redo both enter through [clearRedoLock]. */
    private val clearRedoLock = Any()

    /** Runs the redo again and sets [clearRedoBlocked] from its result: blocked on clear_incomplete or an exception, free otherwise. */
    private fun retryClearRedo(ctx: Context) = synchronized(clearRedoLock) { retryClearRedoLocked(ctx) }

    private fun retryClearRedoLocked(ctx: Context) {
        // Unknown snapshot: the redo waits for a known state (never run as "no account").
        if (NativeWallet.vault(ctx).snapshotState() == null) {
            scheduleSnapshotRefresh(ctx)
            return
        }
        // add7: the redo finishes the account that clear_pending names (its own group only), not the vault's current account; a no-account marker
        // names none, so no page is attributed and none is erased.
        val markerAccount = (ClearFlagFiles(pageRecordFiles(ctx)).clearPendingOwner() as? PendingOwner.Owned)?.eoa
        runCatching { identityClear(ctx, markerAccount).redoIfInterrupted() }
            .onSuccess { code ->
                code?.let { Log.i(TAG, "identity clear redo result=$it") }
                clearRedoBlocked = code == IdentityClearCode.CLEAR_INCOMPLETE
            }
            .onFailure {
                Log.w(TAG, "identity clear redo failed: ${it.javaClass.simpleName}")
                clearRedoBlocked = true
            }
        // N3: a redo that is no longer blocked lets the history requests waiting for it (Wait.CLEAR) run their gate again.
        if (!clearRedoBlocked) main.post { drainParkedHistory() }
    }

    /** The account of the active pointer, lower-case, or null when it is not set or not readable. Read before the redo removes it. */
    private fun activePointerAccount(ctx: Context): String? = try {
        pageRecordFiles(ctx).read(DeviceFlagFiles.ADDRESS)?.toString(Charsets.UTF_8)?.lowercase()?.takeIf { it.isNotEmpty() }
    } catch (_: Exception) {
        null
    }

    /**
     * PY.8 第 7 项 (r3rd (i); r3rf (a)), narrowed by 25.52Y.85 第 6 条 (rc2.2-qa item 2): the orphan sweep removes migration
     * records only as the continuation of an interrupted clear ([clearPending], read strictly at start-up), and only of the account that clear
     * involves ([involved], the pointer read before the redo). [OrphanSweepRule] decides the candidates. A live account (the new account) is
     * never removed. Each candidate gets the C.3 check (any one of L, P readable natively, or a chain backup); a passing one is removed in
     * M → N → lastCode order, a refused one is kept. An unknown snapshot, a wallet or an unreadable store keeps everything.
     * Only codes and counts are logged, never an account value. Returns false when a removal failed (clear_incomplete; the redo continues).
     */
    private fun sweepOrphanMigrations(ctx: Context, clearPending: Boolean, involved: String?): Boolean {
        // The live account is needed to exclude it: an unknown snapshot is not "no live account" (fail closed).
        val snap = NativeWallet.vault(ctx).snapshotState() ?: return false
        val live = (snap as? NativeWalletVault.State.Ready)?.eoa
        val accounts = NativeWallet.migrationNames(ctx).mapNotNull { migrationAccountOfName(it) }.distinct()
        // PY.8 第 7 项: W present, or unreadable (the answer unknown), keeps every account (fail closed; nothing is removed).
        val wallet = holdsWallet(ctx, NativeWallet.migrationFiles(ctx), pageRecordFiles(ctx))
        if (wallet != false) {
            // a diagnostic code and the kept count only, never an account value.
            val code = if (wallet == null) "orphan_sweep_wallet_unknown" else "orphan_sweep_wallet_present"
            Log.i(TAG, "$code kept=${accounts.size}")
            return true
        }
        // B5: the orphan sweep removes no migration record; every account is kept and counted.
        val candidates = OrphanSweepRule.accountsToRemove(clearPending, involved, live, accounts)
        Log.i(TAG, "orphan migration sweep removed=0 kept=${accounts.size} candidates=${candidates.size}")
        return true
    }

    /**
     * Whether any wallet material may still exist: true, false, or null when the storage cannot be read (then the clear is refused,
     * PY.10 / PY.8 第 6 项).
     */
    private fun holdsWallet(ctx: Context, vaultFiles: VaultFiles, page: AndroidVaultFiles): Boolean? {
        val vaultHas = try {
            listOf(NativeWalletVault.REC, NativeWalletVault.MARK, NativeWalletVault.MNEM, NativeWalletVault.INTENT, NativeWalletVault.COMMIT)
                .any { vaultFiles.read(it) != null }
        } catch (_: Exception) {
            return null
        }
        val pageHas = try {
            page.names().any { !isFlagFile(it) }
        } catch (_: Exception) {
            return null
        }
        // the shipped wallet copy (and the other published stores) is kept, so it is not counted as held here.
        return vaultHas || pageHas
    }

    /** The legacy wallet copy state, as a non-secret word: found (the shipped copy is there), absent, or unreadable. */
    private fun legacyStoreState(ctx: Context): String = try {
        if (ctx.getSharedPreferences(BeamioChatWalletKeyStore.PREFS, Context.MODE_PRIVATE).all.isNotEmpty()) "found" else "absent"
    } catch (_: Exception) {
        "unreadable"
    }

    /** The number of published stores the clear keeps (count only): the shipped wallet copy, the PGP store, the inbox. Never a value. */
    private fun keptPublishedCount(ctx: Context): Int {
        val wallet = legacyStoreState(ctx) != "absent"
        val pgp = try {
            ctx.getSharedPreferences("beamio_chat_pgp_v1", Context.MODE_PRIVATE).all.isNotEmpty() ||
                ctx.getSharedPreferences("beamio_chat_pgp_plain_v1", Context.MODE_PRIVATE).all.isNotEmpty()
        } catch (_: Exception) {
            false
        }
        val inbox = try {
            BeamioConetChatInboxStore.list(ctx).isNotEmpty()
        } catch (_: Exception) {
            false
        }
        return listOf(wallet, pgp, inbox).count { it }
    }

    private fun isFlagFile(name: String): Boolean {
        val bare = name.removeSuffix(".tmp")
        return bare.startsWith(ClearFlagFiles.BACKUP_PREFIX) || bare in setOf(
            DeviceFlagFiles.POINTER, DeviceFlagFiles.ADDRESS, DeviceFlagFiles.LEGACY,
            ClearFlagFiles.CLEAR_PENDING, ClearFlagFiles.LEGACY_REPORT, ClearFlagFiles.IDENTITY_CLEARED,
        )
    }

    /**
     * The account whose migration records logout must check: the wallet's account only. Null when the wallet is not Ready: there is no account
     * then, and the legacy PGP record is neither read for its owner nor used as a fallback.
     */
    private fun recoveryAccountOf(ctx: Context): String? {
        // 25.52Y.75: the snapshot. An unknown snapshot is not an account and not "no account" either: the caller must check that it is known.
        (NativeWallet.vault(ctx).snapshotState() as? NativeWalletVault.State.Ready)?.let { return it.eoa }
        return null
    }

    /**
     * Hand the page what the inbox store holds and the page has not been given
     * in this session (received while it was not running, or never confirmed).
     */
    private fun replayInbox(ctx: Context, s: Session) {
        // Off the main thread. Each stored message is a PGP decrypt (a Keystore operation, 3.5 s on the S25) and finishInit runs on
        // the main thread. The decrypt callback still posts the handling of a decrypted line to the main thread, and the dedupe lets the replay and the
        // listen deliver the same message once (SeenArmor.markSeen).
        network.conet.chat.nativekey.InboxReplay.start(
            execute = { io.execute(it) },
            load = { BeamioConetChatInboxStore.list(ctx) },
            hashOf = { it.armorHash },
            isPending = { s.pendingAcks.containsKey(it) },
            forget = { seenArmor.forget(it) },
            decrypt = { e ->
                BeamioConetChatListenSession.decryptArmor(ctx, s, e.armor) { line, hash ->
                    handleInbound(s, line, hash, e.viaDomain, e.armor, replay = true)
                }
            },
            log = { Log.i(TAG, it) },
        )
    }

    /**
     * `pgpDecryptInbound` (spec 25.34, A1). Order: `reqId`, then the gate (25.34.4), then the payload in
     * [PgpDecryptInbound.answer]. The plaintext goes only into the ack. The log holds the command name and result code.
     */
    /**
     * 25.52AT.1 steps 1 and 2 for a CRED command (25.52AQ.2): an invalid reqId is `bad_request`; otherwise a credential field is
     * `key_over_bridge_refused`, with the field names and no values. Only the names are logged. The gate is not run, and no state changes.
     */
    private fun refuseCredential(command: String, body: JSONObject, names: List<String>) {
        val reqId = PgpDecryptInbound.reqIdOf(body)
        val code = if (reqId == null) "bad_request" else "key_over_bridge_refused"
        Log.i(TAG, "$command result=$code fields=${names.joinToString(",")}")
        val payload = JSONObject().put("type", "ack").put("reqId", reqId ?: JSONObject.NULL).put("ok", false).put("error", code)
        // 25.52BG.5: the names of an ack-level refusal are in the result, not at the top level.
        if (reqId != null) payload.put("result", JSONObject().put("names", JSONArray(names)))
        emitEvent(payload)
    }

    private fun handlePgpDecryptInbound(body: JSONObject) {
        val reqId = PgpDecryptInbound.reqIdOf(body)
        fun refuse(code: String, reason: String? = null) {
            val payload = JSONObject().put("type", "ack").put("reqId", reqId ?: JSONObject.NULL).put("ok", false).put("error", code)
            // The reason of a not_ready for a missing passcode package sits at the top level, beside error (shared vector A-08).
            reason?.let { payload.put("reason", it) }
            emitEvent(payload)
            Log.i(TAG, "pgpDecryptInbound result=$code")
        }
        if (reqId == null) return refuse("bad_request")
        val ctx = appContext ?: return refuse("not_ready")
        // The shipped key belongs to its recorded account only; a different current session must use its own active key.
        // An old key that is not the recipient or cannot decrypt must not block the active key of this account.
        val chatEoa = currentSession()?.eoa?.takeIf { it.isNotEmpty() }
        val nativeEoa = NativeSessionState.readyEoa()
        val sessionEoa = if (chatEoa != null && nativeEoa != null && !chatEoa.equals(nativeEoa, ignoreCase = true))
            null else chatEoa ?: nativeEoa
        val legacy = PgpDecryptInbound.legacyAnswerOrNull(
            body, sessionEoa, LegacyPgpReader.shippedArmor(ctx),
            runCatching { BeamioChatPgpStore.legacyOwnerEoa(ctx) }.getOrNull(),
        )
        if (legacy != null) {
            emitEvent(JSONObject().put("type", "ack").put("reqId", reqId).put("ok", true).put("result", legacy.result))
            Log.i(TAG, "pgpDecryptInbound result=ok source=shipped")
            return
        }
        val vault = NativeWallet.vault(ctx)
        // An unreadable vault is unknown: not_ready, one answer (25.52Y.84), never a gate that allows a decrypt.
        // The snapshot only (no monitor wait), and the key-only flag only when it can matter, vouched for by the records'
        // signature, else read live as before. Each inbound message used to pay `state()` and `keyOnlyLive()`: two StrongBox decrypts on top of the key's own.
        val sessionReady = NativeSessionState.isReady()
        val read = try {
            network.conet.chat.nativekey.VaultGateReader.read(vault, sessionReady)
        } catch (_: Exception) {
            return refuse("not_ready")
        }
        val state = read.state ?: run {
            scheduleSnapshotRefresh(ctx)
            return refuse("not_ready")
        }
        val gate = NoKeyGate.gateOf(state, sessionReady, keyOnly = read.keyOnly)
        PgpDecryptInbound.gateRefusal(gate, state is NativeWalletVault.State.Locked)?.let { return refuse(it, NoKeyGate.lockedReasonTopLevel(state)) }
        val eoa = (state as? NativeWalletVault.State.Ready)?.eoa ?: return refuse("not_ready")
        val pgp = NativeWallet.pgpFor(ctx, eoa)
        val source = object : PgpDecryptInbound.Source {
            // An unreadable key store is unknown: a null subkey is not_ready in PgpDecryptInbound; a failed decrypt is a failed literal.
            override fun subkeyKeyIdHex(): String? = try {
                pgp.identity()?.subkeyKeyId
            } catch (_: Exception) {
                null
            }
            override fun decryptLiteral(armoredMessage: String): NativePgp.LiteralResult = try {
                NativeWallet.decryptInboundLiteral(ctx, armoredMessage, eoa)
            } catch (_: Exception) {
                NativePgp.LiteralResult.fail("store_unreadable")
            }
        }
        val answer = PgpDecryptInbound.answer(body, eoa, source)
        if (!answer.ok) return refuse(answer.error ?: "decrypt_failed")
        emitEvent(JSONObject().put("type", "ack").put("reqId", reqId).put("ok", true).put("result", answer.result))
        Log.i(TAG, "pgpDecryptInbound result=ok")
    }

    /** N0 `walletAddress` (spec 25.18.2): the account EOA, no signature. */
    private fun walletAddressCommand(body: JSONObject) {
        val reqId = echoId(body)
        val ctx = appContext ?: run {
            ack(reqId, false, error = "not_initialised")
            return
        }
        // A vault that cannot be read is unknown: not_ready, one answer for this reqId (25.52Y.84, Y.104 第 3 条), never no_key.
        val out = try {
            NativeWalletCommands.walletAddress(NativeWallet.vault(ctx))
        } catch (_: Exception) {
            ack(reqId, false, error = "not_ready")
            return
        }
        if (out.code == "ok") ack(reqId, true, result = JSONObject().put("address", out.address))
        else ack(reqId, false, error = out.code)
    }

    /**
     * C2 `gossipSign` (spec 25.23): `{kind, message}`. `message` is the caller's gossip string; it is signed as
     * its UTF-8 bytes. Only `gossip`, `envelope` and `group` are accepted. The reply carries the signature and
     * the signing address, never the key.
     */
    private fun gossipSignCommand(body: JSONObject) {
        val reqId = echoId(body)
        val ctx = appContext ?: run {
            ack(reqId, false, error = "not_initialised")
            return
        }
        val kind = body.optString("kind", "")
        val message = body.optString("message", null) ?: run {
            ack(reqId, false, error = "bad_request")
            return
        }
        // FX.1, FY.1 (r3hy, 25.52FU.1): the request fields are checked before any signature. The page's deferAck comes from init.
        val pageDeferAck = currentSession()?.deferAck == true
        SignRequestRule.check(kind, body, pageDeferAck)?.let { refusal ->
            ack(reqId, false, error = refusal)
            return
        }
        // order step 1: the signature takes the current plain set (read only) first; the vault path is the fallback.
        val msgBytes = message.toByteArray(Charsets.UTF_8)
        // The account is the native account in use (the vault's active account) when there is one; the store answers only for that account, or when the
        // vault has no active account. Otherwise the vault path decides, as before.
        val storeCurrent = MnemonicSetStore(File(ctx.noBackupFilesDir, MnemonicSetStore.DIRECTORY)).current()
        val vaultState: NativeWalletVault.State? = try { NativeWallet.vault(ctx).state() } catch (_: Exception) { null }
        // (store-primary): the effective source decides; a blocked source never falls back to the vault.
        val source = NativeSource.decide(vaultState, storeCurrent, NativeSessionState.readyEoa())
        val out = NativeMessageSigner.signBySource(source, storeCurrent, kind, msgBytes) { NativeMessageSigner.sign(NativeWallet.vault(ctx), kind, msgBytes) }
        if (out.code == "ok") {
            ack(reqId, true, result = JSONObject().put("signature", out.value).put("address", out.address))
        } else {
            ack(reqId, false, error = out.code)
        }
    }

    /**
     * The shared shape of the three page-open commands (spec r3t §25.41.3, r3x §25.46.10). The decision is
     * [NativeOpenRules]; this sends its ack. A refused field is logged by name only. The reqId is echoed as sent, or null.
     */
    private fun nativeOpenAck(
        body: JSONObject,
        type: String,
        resultType: String? = null,
        decide: (List<String>, Any?) -> NativeOpenRules.Reply,
    ) {
        val fields = body.keys().asSequence().map { it.toString() }.toList()
        NativeOpenRules.firstCredentialField(fields)?.let { Log.w(TAG, "$type refused field: $it") }
        val reqId = PgpDecryptInbound.reqIdOf(body)
        // Any exception on the open path is a closed answer: the page is not left open by a failed decision.
        val reply = try {
            decide(fields, reqId)
        } catch (_: Exception) {
            NativeOpenRules.Reply(NativeOpenRules.NOT_AVAILABLE)
        }
        emitEvent(NativeOpenRules.ackPayload(reqId, reply))
        // the result follows the ack for the same reqId (already_bound or lookup_unavailable: no eoa, no page).
        if (resultType != null && reply.result != null) {
            // 25.52Y.138 第 1 項: the nested shape for account create (these answers are failures); shared with the vector runner.
            emitEvent(NativeOpenRules.resultPayload(resultType, reqId, reply.result))
        }
    }

    /**
     * The storage side of an entry command (25.52Y.88 第 3 項, 25.52Y.142 第 3 項): read from the snapshot only, so the keystore is not touched on the
     * caller's thread. No context, or a snapshot that cannot be read, is not_ready.
     */
    private fun entryStorageNotReady(): Boolean {
        val ctx = appContext ?: return true
        return try {
            NativeOpenRules.storageNotReady(NativeWallet.vault(ctx).snapshotState())
        } catch (_: Exception) {
            true
        }
    }

    /** The current set of the two-state store; a read that fails is unknown (never absent). Read only. */
    private fun storeCurrentOf(context: Context): MnemonicSetStore.Current = try {
        MnemonicSetStore(File(context.applicationContext.noBackupFilesDir, MnemonicSetStore.DIRECTORY)).current()
    } catch (_: Exception) {
        MnemonicSetStore.Current.Unknown("store_unreadable")
    }

    /**
     * `pwaWalletSync` (SPEC-v2 §2, D116; Peter's ruling J389). The shell checks only the source (the trusted origin). The request is either a plaintext
     * `phrase` or a `cipher` object with its `passcode`; the decision is [PwaSyncCipher.decide]. The account is the one the phrase derives; the request's
     * `eoa` and `seq` are not read. A refusal (bad_request, unlock_failed, verify_failed) writes nothing and changes no session. A qualified phrase is
     * stored (plaintext as PLAIN, a cipher object as sent) and the SDK is initialised in memory from it, whether the write commits or not (step 7).
     * Answers: ok with `result.sync` (`updated` or `idempotent`); a write failure is `write_failed` with its reason.
     */
    private fun pwaWalletSyncCommand(body: JSONObject) {
        val reqId = echoId(body)
        // B2 / R3 (r2.4.8): the gate lets this name through so that the handler checks the shell's trustedOrigin marker before anything else.
        NativeSyncAck.admit(body)?.let { code ->
            Log.i(TAG, NativeSyncAck.refusedLogLine(code))
            return ack(reqId, false, error = code)
        }
        val ctx = appContext ?: return writeFailedAck(reqId, NativeSyncAck.STORAGE_WRITE)
        val store = MnemonicSetStore(File(ctx.noBackupFilesDir, MnemonicSetStore.DIRECTORY))
        // SPEC-v2 §2 (D116): the decision reads no `eoa` and no `seq`; the account is the one the phrase derives. A refusal writes nothing.
        when (val d = PwaSyncCipher.decide(store, body)) {
            is PwaSyncCipher.Decision.Refused -> {
                Log.i(TAG, NativeSyncAck.refusedLogLine(d.code))
                ack(reqId, false, error = d.code)
            }
            is PwaSyncCipher.Decision.Applied -> try {
                // SPEC-v2 §2 step 7: the SDK is initialised in memory from the phrase. The store result never blocks it, and the answer does not wait for it.
                when (d.form) {
                    PwaSyncCipher.Form.PLAIN -> prepareSession(d.eoa, d.key)
                    PwaSyncCipher.Form.CIPHER -> {
                        NativeSessionState.unlockWith(d.eoa, d.key)
                        BeamioConetChatSignBroker.setNativeSigner(d.key)
                    }
                }
                val outcome = d.outcome
                if (d.committed && outcome != null) {
                    Log.i(TAG, NativeSyncAck.logLine(outcome))
                    if (!network.conet.chat.nativekey.AccountPointerEvents.ownerEoa().equals(d.eoa, ignoreCase = true)) {
                        network.conet.chat.nativekey.AccountPointerEvents.notifyChanged(d.eoa)
                    }
                    // J74 (protocol item 4, commit 6): a committed write is an unlock event for the locked history waits, as on iOS. The drain serves them
                    // again; a wait that is still locked parks again.
                    MainPoster.post { historyCore.onWalletCommitted() }
                    // Decision 10: after the commit, the existing warm-up runs (wallet snapshot, public identity snapshot, K trigger).
                    network.conet.chat.nativekey.VaultWarmUp.start(ctx, kpgpTriggerFor(ctx))
                }
                MnemonicPreread.invalidateForSync()
                publishAfterSync(ctx)
                if (!d.committed || outcome == null) {
                    Log.i(TAG, "pwaWalletSync write_failed reason=${d.writeReason}")
                    return writeFailedAck(reqId, d.writeReason ?: NativeSyncAck.STORAGE_WRITE)
                }
                ack(reqId, true, result = JSONObject().put("sync", checkNotNull(NativeSyncAck.syncLabel(outcome))))
            } finally {
                d.key.fill(0)
            }
        }
    }

    /**
     * Step 3 of the warm-up: the K_pgp upgrade trigger for [ctxIn]. The command entry and the sync after a commit (r8, owner decision 10)
     * both start the warm-up with it.
     */
    private fun kpgpTriggerFor(ctxIn: Context): () -> Unit {
        val kpgpTriggerStep: () -> Unit = kStep@{
            if (!network.conet.chat.nativekey.KpgpUpgradeTrigger.pending()) return@kStep
            val ownerGeneration = network.conet.chat.nativekey.AccountPointerEvents.generation()
            io.execute {
                // The trigger never takes the vault's monitor. It reads the snapshot; with none yet it asks the
                // snapshot thread to compute one and leaves, and the next command (pending() stays true) tries again.
                val vaultState = try {
                    network.conet.chat.nativekey.KpgpUpgradeTrigger.snapshotOrSchedule(
                        network.conet.chat.nativekey.NativeWallet.vault(ctxIn),
                    ) { network.conet.chat.nativekey.VaultSnapshotRefresh.schedule(ctxIn) }
                } catch (_: Exception) {
                    null
                }
                var storeAccount: StoreAwareAccount.Resolution.Account? = null
                val eoa = when (vaultState) {
                    is network.conet.chat.nativekey.NativeWalletVault.State.Ready -> vaultState.eoa
                    is network.conet.chat.nativekey.NativeWalletVault.State.NoKey ->
                        (StoreAwareAccount.resolveOnDevice(ctxIn) as? StoreAwareAccount.Resolution.Account)?.also { storeAccount = it }?.eoa
                    else -> null
                }
                if (eoa == null || !network.conet.chat.nativekey.AccountPointerEvents.owns(eoa, ownerGeneration)) return@execute
                val trigger = network.conet.chat.nativekey.KpgpUpgradeTrigger
                if (trigger.claimFor(eoa, System.currentTimeMillis())) {
                    // The claim is always given back, whatever ends the run (an Error included): otherwise the account would answer busy for good.
                    var given = false
                    try {
                        if (!network.conet.chat.nativekey.AccountPointerEvents.owns(eoa, ownerGeneration)) {
                            trigger.release(eoa, System.currentTimeMillis())
                            given = true
                            return@execute
                        }
                        val result = try {
                            network.conet.chat.nativekey.KpgpUpgrade.fromDevice(
                                ctxIn, eoa, userClick = false, nowSec = System.currentTimeMillis() / 1000L, storeAccount = storeAccount,
                            )
                        } catch (_: Exception) {
                            // Any internal exception is pgp_migration_retry, with no cause code.
                            null
                        }
                        val code = result?.action ?: "pgp_migration_retry"
                        given = true
                        if (!network.conet.chat.nativekey.AccountPointerEvents.owns(eoa, ownerGeneration)) return@execute
                        if (code == "keep_existing" || code == "upgraded_from_L" || code == "upgraded_from_chain" || code == network.conet.chat.nativekey.KpgpUpgrade.FIRST_IDENTITY_REGISTERED) trigger.settle(eoa)
                        else trigger.release(eoa, System.currentTimeMillis())
                        if (code == "keep_existing" || code == "upgraded_from_L" || code == "upgraded_from_chain" || code == network.conet.chat.nativekey.KpgpUpgrade.FIRST_IDENTITY_REGISTERED) {
                            refreshSessionRouteAfterVerifiedRegistration(ctxIn, eoa)
                            // Unconditional on the refresh's own early returns (r2 M3): a pending session of this account is re-armed.
                            kickPendingSession(ctxIn, eoa)
                        }
                        // The page learns the state through the event channel; success is silent, a retry state shows the existing retry notice.
                        // The first-identity codes go to the production state events only (FirstIdentityEvents), never to the page's retry notice.
                        if (code != "keep_existing" && code != "upgraded_from_L" && !code.startsWith("first_identity_")) {
                            emitEvent(JSONObject().put("type", "pgpUpgradeState").put("code", code))
                        }
                    } finally {
                        if (!given) trigger.release(eoa, System.currentTimeMillis())
                    }
                }
            }
        }
        return kpgpTriggerStep
    }

    /**
     * A confirmed first-identity route can arrive after init has started the listener. Adopt only the route
     * recorded for this same account after chain readback; never use the account-agnostic store fallback here.
     */
    private fun refreshSessionRouteAfterVerifiedRegistration(ctx: Context, registeredEoa: String) {
        val s = currentSession() ?: return
        val ownerGeneration = s.walletGeneration
        if (!sessionOwnsWallet(s)) return
        val activeEoa = currentSession()?.eoa ?: return
        if (!activeEoa.equals(registeredEoa, ignoreCase = true)) return
        val roster = try {
            BeamioChatPgpStore.loadSiNodes(ctx).map { it.domain to it.armoredPublicKey }
        } catch (_: Exception) {
            return
        }
        val routeArmor = network.conet.chat.nativekey.FirstIdentityRegistered.routeArmor(registeredEoa, roster)
            ?: return
        val accepted = SessionRouteRefresh.verifiedRouteForSession(
            sessionEoa = s.eoa,
            activeSessionEoa = activeEoa,
            registeredEoa = registeredEoa,
            routeArmor = routeArmor,
        ) ?: return
        val routeKeyId = BeamioOwnRouteCheck.routeKeyId(accepted)
        if (routeKeyId.isBlank()) return
        main.post {
            if (currentSession() !== s || s.destroyed || !sessionOwnsWallet(s) ||
                s.walletGeneration != ownerGeneration || !s.eoa.equals(registeredEoa, ignoreCase = true)) return@post
            val previousRouteKeyId = BeamioOwnRouteCheck.routeKeyId(s.ownRouteArmoredPublicKey)
            s.ownRouteArmoredPublicKey = accepted
            s.nodes.firstOrNull { it.domain.equals(routeKeyId, ignoreCase = true) }
                ?.let { s.mailboxIp = it.ip }
            Log.i(TAG, "own route refreshed from confirmed account state")
            if (listen.isRunning()) {
                if (previousRouteKeyId.isNotEmpty() && previousRouteKeyId != routeKeyId) reopenListen(ctx, s)
                else listen.retryNow()
            }
        }
    }

    /**
     * The SDK's own session preparation after a phrase is stored as current (owner decision 5): the signer takes a copy of the key and the session
     * of [eoa] is ready. The caller zeroes its own key.
     */
    private fun prepareSession(eoa: String, key: ByteArray) {
        BeamioConetChatSignBroker.setNativeSigner(key)
        NativeSessionState.markReady(eoa)
    }

    /**
     * The pre-read answer after a sync: the vault's independent read when the vault can be built, unknown otherwise. The store was written without it
     * (r7 decision 4), so a vault that cannot be built never refuses a write.
     */
    private fun publishAfterSync(ctx: Context) {
        val vault = try {
            NativeWallet.vault(ctx)
        } catch (_: Exception) {
            null
        }
        val answer = vault?.let { MnemonicPreread.vaultAnswerOrUnknown(it) { legacyReportOf(ctx) } } ?: MnemonicPreread.Answer.Unknown
        MnemonicPreread.publishAfterSync(null, answer)
    }

    /**
     * `pwaEmptySignal` (r2.5.2 53): the PWA's read state with a sequence, on the lifecycle route. Refused without the shell's trustedOrigin;
     * `seq` must be an integer; an older sequence is stale. Only `explicit_empty` is an empty PWA side. The narrow discard runs only when the
     * native read of the same call is explicit_empty too (46, 53(7)); a PENDING discard is answered write_failed with internal_state.
     */
    private fun pwaEmptySignalCommand(body: JSONObject) {
        val reqId = echoId(body)
        NativeSyncAck.admit(body)?.let { return ack(reqId, false, error = it) }
        NativeSyncAck.credentialRefusal(body, allowedField = null)?.let { return ack(reqId, false, error = it) }
        // shellTxSeq: an integer in 0 .. 2^53 - 1; 1.0, 1e0, negatives and 2^53 and above are bad_request.
        val seq = NativeSyncAck.seqOf(body) ?: return ack(reqId, false, error = NativeSyncAck.BAD_REQUEST)
        val pwaState = PwaEmptySignal.stateOf(body.optString("pwaState", ""))
        if (!PwaEmptySignal.accept(seq, pwaState)) return ack(reqId, false, error = NativeSyncAck.STALE_SEQ)
        if (pwaState == PwaEmptySignal.EXPLICIT_EMPTY) {
            val ctx = appContext
            if (ctx != null) {
                val vault = try {
                    NativeWallet.vault(ctx)
                } catch (_: Exception) {
                    null
                }
                if (vault != null) {
                    val outcome = try {
                        vault.discardPrivateOnly(pwaExplicitEmpty = true, nativeState = vault.nativeStateLabel())
                    } catch (_: Exception) {
                        NativeWalletVault.DiscardOutcome.PENDING
                    }
                    Log.i(TAG, PwaEmptySignal.discardLogLine(outcome))
                    if (outcome == NativeWalletVault.DiscardOutcome.PENDING) {
                        return ack(reqId, false, error = NativeSyncAck.WRITE_FAILED, reason = NativeSyncAck.INTERNAL_STATE)
                    }
                }
            }
        }
        ack(reqId, true, result = JSONObject().put("state", pwaState))
    }

    /**
     * `nativeMnemonicPreread`: the page's answer from the start-up pre-read. Three states only: `valid` (with the
     * phrase and EOA), `absent` (confirmed), `unknown` (a failed read, a pre-read not finished, or a superseded one). Never an empty result.
     */
    /**
     * The shell's legacy-store report (legacy_report.v1, PY.15): `found`, `absent` or `unreadable`, or null when none was reported. A read failure
     * throws (the pre-read is then unknown).
     */
    private fun legacyReportOf(ctx: Context): LegacyReportState = LegacyStoreReport.readReport(ctx)

    /**
     * Starts the saved-phrase pre-read when none is running and none is cached (see [MnemonicPreread.startIfIdle]). Called from every entry that
     * sets [appContext], so a first foreground or start-from-store event no longer skips the start-up pre-read. Reads only; never throws.
     */
    private fun ensurePreread(ctx: Context, source: String) {
        MnemonicPreread.log = { line -> Log.i(TAG, line) }
        try {
            MnemonicPreread.startIfIdle(source) { MnemonicPreread.vaultAnswer(NativeWallet.vault(ctx)) { legacyReportOf(ctx) } }
        } catch (_: Exception) {
            Log.w(TAG, "preread not started: ${source}")
        }
    }

    /** The read-only view of the old vault for the preread fallback (no write, no removal). Any failure is Unreadable. */
    private fun prereadVaultSource(ctx: Context?): PrereadStoreAnswer.VaultSource {
        if (ctx == null) return PrereadStoreAnswer.VaultSource.Unreadable
        return try {
            val vault = NativeWallet.vault(ctx)
            when (val st = vault.state()) {
                is NativeWalletVault.State.NoKey -> PrereadStoreAnswer.VaultSource.NoKey
                is NativeWalletVault.State.Ready -> {
                    // The phrase is read only when the answer needs it (an empty store); a current set needs only the account's EOA.
                    // The key-only test reads the phrase verdict only (no write); vaultAnswerByVerdict is unchanged (2026-11-22).
                    PrereadStoreAnswer.VaultSource.Ready(st.eoa, {
                        (MnemonicPreread.vaultAnswerByVerdict(vault) as? MnemonicPreread.Answer.Valid)?.phrase
                    }, {
                        vault.keyOnlyPreread()
                    })
                }
                // r10 (decision 27): the lock is not a branch. A locked vault is read as a ready one is: the residue phrase that verifies at the fixed
                // position (its account is the vault's when it is known), and the key-only test. An empty read is absent; a failed read is read_error.
                is NativeWalletVault.State.Locked -> {
                    val residue = vault.phraseOnly()
                    PrereadStoreAnswer.VaultSource.Ready(residue?.first ?: "", { residue?.second }, { vault.keyOnlyPreread() })
                }
            }
        } catch (_: Exception) {
            PrereadStoreAnswer.VaultSource.Unreadable
        }
    }

    private fun nativeMnemonicPrereadCommand(body: JSONObject) {
        // Step (2) (2026-11-22): the answer is the current record of the two-state store, as it is. No passphrase, no unlock,
        // no init wait, no passcode gate. The trusted-origin gate runs first (inside prereadStorePayload). No context is a read error, never absent.
        val ctx = appContext
        val payload = NativeSyncAck.prereadStorePayload(
            echoId(body),
            body,
            current = {
                if (ctx == null) {
                    MnemonicSetStore.Current.Unknown("no_context")
                } else {
                    MnemonicSetStore(File(ctx.noBackupFilesDir, MnemonicSetStore.DIRECTORY)).current()
                }
            },
            // The old vault is the read-only fallback for an empty store (2026-11-22). It is read, never written here.
            vault = { prereadVaultSource(ctx) },
            onDiag = { code -> Log.w(TAG, "nativeMnemonicPreread diag=$code") },
        )
        Log.i(TAG, NativeSyncAck.prereadLogLine(payload.getBoolean("ok")))
        emitEvent(payload)
    }

    /**
     * `nativeRecoveryOpen` (spec §25.41.3, §25.42.3). The result follows as `nativeRecoveryResult` for this reqId. Neither
     * the code nor the phrase ever passes through here.
     */
    private fun nativeRecoveryOpenCommand(body: JSONObject) {
        NativeRecoveryHost.events = { payload -> emitEvent(payload) }
        val notReady = entryStorageNotReady()
        nativeOpenAck(body, "nativeRecoveryOpen") { fields, reqId ->
            NativeOpenRules.recoveryOpen(fields, reqId, NativeOpenRules.recoveryHost, storageNotReady = notReady)
        }
    }

    /**
     * `nativeAccountCreateOpen` (spec r3x §25.46, §25.46.10). The gate is read here and decided in [NativeOpenRules]: G0
     * opens the shell's account page; G1 and G2 answer `not_available` without calling the host; an unregistered page is
     * `not_supported` in every state. It is never `no_key` or `not_ready`.
     */
    private fun nativeAccountCreateOpenCommand(body: JSONObject) {
        val ctx = appContext
        // The result follows as `nativeAccountCreateResult` for this reqId (§25.46.6). No key or phrase passes through here.
        NativeAccountCreateHost.events = { payload -> emitEvent(payload) }
        // The binding lookup may take up to 10 s (§25.52HI.3): the command runs off the caller's thread, and the ack follows the lookup.
        io.execute { nativeAccountCreateOpenRun(ctx, body) }
    }

    private fun nativeAccountCreateOpenRun(ctx: Context?, body: JSONObject) {
        nativeOpenAck(body, "nativeAccountCreateOpen", resultType = "nativeAccountCreateResult") { fields, reqId ->
            // handleCommand sets appContext before dispatch. Without it the gate cannot be read, so the page is not opened.
            // An unreadable gate or vault is not_ready (25.52Y.140): ack only, no page, no event; never a page.
            val gate = ctx?.let {
                try {
                    NativeWallet.vault(it).let { v -> NoKeyGate.gateOf(v.state(), NativeSessionState.isReady(), keyOnly = v.keyOnlyLive()) }
                } catch (_: Exception) {
                    null
                }
            }
            if (gate == null) {
                NativeOpenRules.Reply(NativeOpenRules.NOT_READY)
            } else {
                // Data-safety gate (AccountCreateGuard): only a G0 create can be allowed, and only when the legacy store is confirmed empty,
                // no pointer, no native key, no page copy, and no migration pending. A denial is logged with its code only.
                val denial = if (gate == NoKeyGate.Gate.G0) {
                    ctx?.let { AccountCreateGuard.denialOrClosed { AccountCreateGuard.inputsFor(it) } }
                } else {
                    null
                }
                denial?.let { Log.w(TAG, "nativeAccountCreateOpen refused: $it") }
                val account = body.opt("account") as? String
                NativeOpenRules.accountCreateOpen(
                    fields,
                    reqId,
                    body.opt("account"),
                    gate,
                    NativeOpenRules.accountHost,
                    denial,
                    binding = if (ctx != null && account != null) ({ bindingLookup(ctx, account) }) else null,
                )
            }
        }
    }

    /**
     * The binding lookup before a create (§25.52Z.3, §25.52HH, §25.52HI): one live read of the current registry, then the local sources (HH.2),
     * decided by [BindingDecision]. A tag is looked up by owner; an EOA by account. Nothing is logged here except through the reader's codes.
     */
    private fun bindingLookup(ctx: Context, account: String): BindingCode {
        val kind = if (account.startsWith("0x")) BindingKind.EOA else BindingKind.TAG
        val start = System.nanoTime() / 1_000_000L
        val deadline = RegistryBudget.deadlineFrom(start)
        val reader = ChainRegistryReader()
        val reg = try {
            if (kind == BindingKind.EOA) reader.readAccount(account, deadline) else reader.readOwner(account, deadline)
        } catch (_: Exception) {
            RegistryRead.Invalid("rpc_error")
        }
        val total = System.nanoTime() / 1_000_000L - start
        val (local, device) = bindingLocalSources(ctx, if (kind == BindingKind.EOA) account else null)
        return BindingDecision.decideFromRead(kind, reg, total, local, device)
    }

    /**
     * The local sources of the binding lookup (HH.2, §25.52Y.1, §25.48.4): the wallet key, and K, the SDK account PGP item in the encrypted store
     * (AccountPgpK). Decided by [network.conet.chat.nativekey.BindingLocalSources]. An unreadable keychain or store is fail closed.
     */
    private fun bindingLocalSources(ctx: Context, eoa: String?): Pair<network.conet.chat.nativekey.LocalSource, BindingDevice> {
        val app = ctx.applicationContext
        val vault = try {
            network.conet.chat.nativekey.NativeWallet.vault(app).state()
        } catch (_: Exception) {
            null
        }
        val keyReady = vault is network.conet.chat.nativekey.NativeWalletVault.State.Ready &&
            (eoa == null || vault.eoa.equals(eoa, ignoreCase = true))
        val vaultUnreadable = vault == null || vault is network.conet.chat.nativekey.NativeWalletVault.State.Locked
        val kStore = network.conet.chat.nativekey.AccountPgpK.forDevice(app)
        // The EOA path reads the account's ACTIVE K (a read validates the item: one that names another account is unreadable, fail closed).
        // The tag path has no account, so it asks whether any K exists (kPresent). A non-ACTIVE slot has no store in this build.
        var kActive = false
        var kPresent = false
        var kUnreadable = false
        try {
            if (eoa != null) {
                kActive = kStore.read(eoa, network.conet.chat.nativekey.PgpMigrationPolicy.WORKSPACE) != null
            } else {
                kPresent = kStore.existsAny()
            }
        } catch (_: Exception) {
            kUnreadable = true
        }
        return network.conet.chat.nativekey.BindingLocalSources.of(
            keyReady,
            vaultUnreadable,
            kActive,
            kNonActive = false,
            kUnreadable = kUnreadable,
            kPresent = kPresent,
        )
    }

    private val pgpRestoreWorker = Executors.newSingleThreadExecutor()
    private val PGP_RESTORE_FIELDS = setOf("type", "reqId", "accountKey")
    private val PGP_RESTORE_REFUSED = setOf(
        "privateKeyHex", "privateKeyArmored", "privateKeyArmor", "pgpPrivateKeyArmored", "pgpPassphrase", "passphrase",
        "walletPrivateKey", "mnemonic", "recoveryCode", "pin", "password", "accountPassword",
    )

    /**
     * `pgpRestoreEvaluate` (read only) and `pgpRestore` (evaluate, then write locally on a match; spec §25.35.2 to §25.35.4).
     * The gate has run already, so the wallet is G2. The fields are `type`, `reqId`, `accountKey`. A key or passphrase field
     * is `key_over_bridge_refused`. The chain read and the wallet work run on a worker thread. `pgpRestore` acks `accepted`
     * at once and sends `pgpRestoreResult` when the work is done. Nothing here writes the chain, generates a key, or registers.
     */
    private fun pgpRestoreCommand(body: JSONObject, evaluateOnly: Boolean) {
        val reqId = PgpDecryptInbound.reqIdOf(body)
        fun answer(ok: Boolean, error: String? = null, result: Any? = null) {
            val payload = JSONObject().put("type", "ack").put("reqId", reqId ?: JSONObject.NULL).put("ok", ok)
            if (ok) {
                if (result != null) payload.put("result", result)
            } else {
                payload.put("error", error ?: "error")
                // A failure may carry its honest reason; the other failures pass no result.
                if (result != null) payload.put("result", result)
            }
            emitEvent(payload)
        }
        val keys = body.keys().asSequence().map { it.toString() }.toList()
        if (keys.any { it in PGP_RESTORE_REFUSED }) return answer(false, "key_over_bridge_refused")
        if (keys.any { it !in PGP_RESTORE_FIELDS }) return answer(false, "bad_request")
        if (reqId == null) return answer(false, "bad_request")
        val ctx = appContext ?: return answer(false, "not_ready")
        // A vault that cannot be read is unknown: not_ready, one answer for this reqId (Y.104 第 3 条), never no_key.
        val state = try {
            NativeWallet.vault(ctx).state()
        } catch (_: Exception) {
            return answer(false, "not_ready")
        }
        if (state is NativeWalletVault.State.Locked) {
            // not_ready; the top-level reason passcode_not_provided only for a missing passcode package, none for an unreadable state (shared vectors C-25, C-26).
            emitEvent(NoKeyGate.lockedAck(reqId, state))
            return
        }
        // 0.2.30: a vault with no record may still have its account in the two-state store (store-primary rule). Only that case is widened;
        // a Ready vault keeps its own path.
        var storeAccount: StoreAwareAccount.Resolution.Account? = null
        val eoa = (state as? NativeWalletVault.State.Ready)?.eoa ?: when (val r = StoreAwareAccount.resolveOnDevice(ctx)) {
            is StoreAwareAccount.Resolution.Account -> r.eoa.also { storeAccount = r }
            is StoreAwareAccount.Resolution.NotReady -> {
                // A store v3 set the session has no key for: not_ready with the top-level reason passcode_not_provided; any other store state is unknown:
                // not_ready with no reason (shared vectors C-25, C-26, C-31, C-32).
                emitEvent(NoKeyGate.storeNotReadyAck(reqId, r.reason))
                return
            }
            StoreAwareAccount.Resolution.NoKey -> return answer(false, "no_key")
        }
        val accountKey = body.optString("accountKey", "")
        val cut = accountKey.lastIndexOf(':')
        if (cut <= 0 || cut == accountKey.length - 1 || !accountKey.substring(0, cut).equals(eoa, ignoreCase = true)) {
            return answer(false, "account_mismatch")
        }
        val storeForMachine = storeAccount
        if (evaluateOnly) {
            val once = SingleReply()
            pgpRestoreWorker.execute {
                // An unreadable store during the evaluation is not_ready: one answer for this reqId, never a silent drop (25.52Y.84).
                // The evaluation and the answer are separate, so a failing emit cannot become a second answer (SingleReply).
                val reply = try {
                    // Frozen protocol §13 (single-RPC caliber): chain from the one primary-endpoint read, unknown when it cannot be read (fail closed).
                    // legacy (R2, 2026-12-08): not read, no existence judged; the fixed value is given by FirstIdentityRule.legacyVerdict.
                    val legacy = FirstIdentityRule.legacyVerdict()
                    val chainRead = PgpRestoreBridge.productionChain(eoa)
                    PgpRestoreBridge.evaluate(
                        PgpRestoreBridge.productionMachine(ctx, eoa, chainRead, storeForMachine),
                        legacy = legacy,
                        chain = FirstIdentityRule.chainOfRead(chainRead),
                    )
                } catch (e: Exception) {
                    Log.w(TAG, "pgpRestore evaluate failed: ${e.javaClass.simpleName}")
                    null
                }
                once.once { if (reply != null) answer(true, result = reply) else answer(false, "not_ready") }
            }
            return
        }
        answer(true, result = JSONObject().put("accepted", true))
        val resultOnce = SingleReply()
        pgpRestoreWorker.execute {
            // The ack was sent; the result follows once. An unreadable store is not_ready, never a silent drop (25.52Y.84).
            val event = try {
                PgpRestoreBridge.restore(PgpRestoreBridge.productionMachine(ctx, eoa, storeAccount = storeForMachine))
            } catch (e: Exception) {
                Log.w(TAG, "pgpRestore restore failed: ${e.javaClass.simpleName}")
                JSONObject().put("code", "not_ready")
            }
            resultOnce.once { emitEvent(event.put("type", "pgpRestoreResult").put("reqId", reqId)) }
            Log.i(TAG, "pgpRestore result=${event.optString("code")}")
        }
    }

    private val pgpMigrateWorker = Executors.newSingleThreadExecutor()
    internal val pgpMigrateRunning = AtomicBoolean(false)

    /**
     * `pgpMigrate` (r3at §25.52.4, §25.52.5, §25.52.12): moves the legacy PGP key into the SDK's secure store and verifies it.
     * The request carries no key. The ack is sent at once; the run happens on a worker, and its result is sent as
     * `pgpMigrateResult` with the code and the first 16 characters of the fingerprint. An interrupted run sends nothing; the next
     * `pgpMigrate` resumes it. A second request while a run is in progress is `busy`. Nothing here logs a key or a passphrase.
     */
    private fun pgpMigrateCommand(body: JSONObject) {
        val reqId = PgpDecryptInbound.reqIdOf(body)
        fun answer(ok: Boolean, error: String? = null, fields: List<String>? = null) {
            val payload = JSONObject().put("type", "ack").put("reqId", reqId ?: JSONObject.NULL).put("ok", ok)
            if (!ok) payload.put("error", error ?: "error")
            // 25.52BG.5: the field names are in the result.
            if (fields != null && fields.isNotEmpty()) payload.put("result", JSONObject().put("names", JSONArray(fields)))
            emitEvent(payload)
        }
        val ctx = appContext
        // A vault that cannot be read is unknown: not_ready, one answer for this reqId (Y.104 第 3 条), never a gate that allows a migration.
        // The snapshot only, never the vault's monitor and never a live keystore read on this thread (the first pgpMigrate of a
        // cold start held the chat-command queue for 36.8 s). An unknown snapshot is unknown (G1, not_ready) and asks for a refresh; the key fields and the
        // other refusals below are still judged first, in the same order. Before init the session is not ready, so the gate is G1 whatever keyOnly says.
        val sessionReady = NativeSessionState.isReady()
        val read = try {
            ctx?.let { network.conet.chat.nativekey.VaultGateReader.read(NativeWallet.vault(it), sessionReady) }
        } catch (_: Exception) {
            return answer(false, "not_ready")
        }
        val state = read?.state
        if (ctx != null && state == null) scheduleSnapshotRefresh(ctx)
        var gate = if (state == null || read == null) NoKeyGate.Gate.G1 else NoKeyGate.gateOf(state, sessionReady, keyOnly = read.keyOnly)
        // 0.2.30: a vault with no record may still have its account in the two-state store (store-primary rule). Only that case is widened.
        var storeEoa: String? = null
        var notReadyReason: String? = null
        if (gate == NoKeyGate.Gate.G0 && ctx != null) {
            when (val r = StoreAwareAccount.resolveOnDevice(ctx)) {
                is StoreAwareAccount.Resolution.Account -> { gate = NoKeyGate.Gate.G2; storeEoa = r.eoa }
                is StoreAwareAccount.Resolution.NotReady -> { gate = NoKeyGate.Gate.G1; notReadyReason = r.reason }
                StoreAwareAccount.Resolution.NoKey -> Unit
            }
        }
        when (val ack = PgpMigrationBridge.ackFor(body, gate, state is NativeWalletVault.State.Locked, pgpMigrateRunning.get())) {
            is PgpMigrationBridge.Ack.Refused -> {
                if (ack.code == NoKeyGate.NOT_READY && notReadyReason != null) {
                    emitEvent(
                        JSONObject().put("type", "ack").put("reqId", reqId ?: JSONObject.NULL).put("ok", false)
                            .put("error", NoKeyGate.NOT_READY).put("result", NoKeyGate.notReadyResult(notReadyReason)),
                    )
                    return
                }
                return answer(false, ack.code, ack.fields)
            }
            is PgpMigrationBridge.Ack.Busy -> return answer(false, "busy")
            is PgpMigrationBridge.Ack.Accepted -> Unit
        }
        val c = ctx ?: return answer(false, "not_ready")
        val eoa = (state as? NativeWalletVault.State.Ready)?.eoa ?: storeEoa ?: return answer(false, "locked")
        val id = reqId ?: return answer(false, "bad_request")
        if (!pgpMigrateRunning.compareAndSet(false, true)) return answer(false, "busy")
        answer(true)
        pgpMigrateWorker.execute {
            // The run is computed first, the one result is emitted once (SingleReply): a failing emit is never followed by a second result.
            var event: JSONObject? = null
            try {
                // D-4 (J1070): this command does not read L. A staged N is resumed and verified; the first-run import keeps its own sources.
                val result = BeamioPgpMigrationImport.runWithoutLegacy(c, eoa)
                event = PgpMigrationBridge.eventFor(id, result)
                Log.i(TAG, "pgpMigrate result=${result.code.wire}")
            } catch (_: PgpMigrationInterrupted) {
                // Interrupted: no event (§25.52.12). The stored state is resumed by the next request.
                Log.i(TAG, "pgpMigrate interrupted")
            } catch (e: Exception) {
                // A store that cannot be read during the run is unknown: the reread code, never a success or a confirmed none (25.52Y.84).
                event = PgpMigrationBridge.eventFor(id, MigrationResult(MigrationCode.REREAD_FAILED))
                Log.w(TAG, "pgpMigrate failed: ${e.javaClass.simpleName}")
            } finally {
                pgpMigrateRunning.set(false)
            }
            val payload = event ?: return@execute
            SingleReply().once { emitEvent(payload) }
        }
    }

    /**
     * `pgpIdentityCreate` (§25.35.2, §25.35.3, §25.37.4 b): the on-chain registration path is pending approval (§25.44), so
     * the bridge answers `pgpIdentityCreateResult` with `waiting_registration` and writes nothing to the chain. An unknown
     * `reqId` gets the event with a null reqId, as the other results do.
     */
    /**
     * `pgpUpgradeRetry` (25.52Y.63 第 2 项, 25.52Y.64 PR-01..08): the user's click on the upgrade retry. Fields are `type`, `reqId`, `accountKey`;
     * a key, passphrase or armor field is `key_over_bridge_refused` before anything is read. The vault is read on the io executor only, never on the
     * caller's thread. A new key is generated only with the native confirmation, which this build does not have: the click alone never generates
     * (the result is pgp_migration_retry). Every result reaches the page as a pgpUpgradeState event, keep_existing included.
     */
    /** Computes the vault snapshot on the io executor (25.52Y.75): the keystore is never opened on the caller's thread for the gate. */
    private fun scheduleSnapshotRefresh(ctx: Context) {
        network.conet.chat.nativekey.VaultSnapshotRefresh.schedule(ctx)
    }

    /**
     * `accountCleanupOld` (25.52Y.91, Y.100): the page's cleanup after the user's native confirmation, run on the io thread. One ack for this reqId.
     * No key, phrase or confirmation passes through the payload: the confirmation is the native screen's record (CleanupConfirmation).
     */
    private fun accountCleanupOldCommand(body: JSONObject) {
        // Gate, then ReadBackCheck, then the isolation run only: an old account's items are never listed or removed (isolatedFromDeletion, add4b, J587).
        val ctx = appContext
        io.execute {
            // The dispatch (AccountCleanupDispatch) runs the same AccountCleanupRun the bridge builds; the module only supplies the context.
            val ack = AccountCleanupDispatch.handle(
                reqId = body.opt("reqId"),
                body = body,
                nativeNewAccount = {
                    ctx?.let { (NativeWallet.vault(it).state() as? NativeWalletVault.State.Ready)?.let { ready -> ready.eoa.lowercase() + ":default" } }
                },
                runFor = { ctx?.let { accountCleanupRunFor(it) } },
            )
            emitEvent(ack)
        }
    }

    /**
     * The run of one accountCleanupOld, built per call: the old-account set is enumerated from this device for the new account of this call (decision
     * every identifiable account but the new one). The read-back verdict is the native re-read against the payload accountKey (v191); the page's
     * automatic confirmation (v193) records the marker only on a passing read-back. Then the run only isolates the old accounts' items: nothing is
     * deleted (add4b, J587 "只隔离、不删"); the adapters are wrapped by isolatedFromDeletion.
     */
    private fun activePointerOf(ctx: Context): String? = (NativeWallet.vault(ctx).snapshotState() as? NativeWalletVault.State.Ready)?.eoa

    private fun accountCleanupRunFor(ctx: Context): CleanupRun = fun(
        fields: List<String>,
        accountKey: String?,
        idempotencyKey: String?,
        newAccountKey: String?,
        readable: Boolean,
    ): AccountCleanupOld.Outcome {
        val newEoa = newAccountKey?.substringBefore(':')?.lowercase()
        // SNAP-01: one read of the active pointer for this whole run.
        val snap = network.conet.chat.nativekey.AccountCleanupWiring.takeSnapshot { activePointerOf(ctx) }
        val state = AndroidVaultFiles(java.io.File(ctx.filesDir, "account_cleanup_v1"))
        val kPgp = AccountPgpK.cleanupBackend(ctx)
        val oldAccounts: Set<String>? = if (newEoa != null) {
            AccountCleanupWiring.oldAccounts(
                filesDir = ctx.filesDir,
                noBackupDir = ctx.noBackupFilesDir,
                kPgp = kPgp,
                legacyPgpOwner = { BeamioChatPgpStore.legacyOwnerEoa(ctx) },
                walletCopyOwner = { BeamioChatWalletKeyStore.ownerEoa(ctx) },
                newEoa = newEoa,
                // The vault's own phrase verifier: a mnemonic record names its account only when its phrase verifies.
                mnemPhrase = { bytes -> NativeWallet.vault(ctx).phraseItemOf(bytes) },
            )
        } else {
            emptySet()
        }
        // An unreadable enumeration source: not_ready, nothing deleted (v220 240.4(5)).
        if (oldAccounts == null) return AccountCleanupOld.Outcome(AccountCleanupOld.NOT_READY, emptyList(), emptyList(), cleanupPending = false)
        val run = AccountCleanupRun(
            journal = CleanupJournal(state),
            confirmation = CleanupConfirmation(state),
            adapters = AccountCleanupWiring.adapters(
                filesDir = ctx.filesDir,
                noBackupDir = ctx.noBackupFilesDir,
                kPgp = kPgp,
                oldAccounts = oldAccounts,
                // The vault's own monitor: the wallet removal takes it and re-reads the owner (v212 232.5).
                vaultMonitor = NativeWallet.vault(ctx),
                // The environment's active account, read without blocking (the vault's published snapshot); null when not known.
                activeAccount = { snap.eoa },
                // SNAP-06 production read of each old account's local history (three-valued; unknown is kept and retried).
                hasUnsent = { network.conet.chat.nativekey.AccountCleanupWiring.historyUnsentRead(it) },
                mnemPhrase = { bytes -> NativeWallet.vault(ctx).phraseItemOf(bytes) },
            ).map { AccountCleanupWiring.isolatedFromDeletion(it) },
        )
        // SNAP-01: the verdict and the auto-confirmation use the one snapshot taken at the start of this run.
        val verdict = network.conet.chat.nativekey.AccountCleanupWiring.readBackVerdict(accountKey, snap)
        if (verdict == network.conet.chat.nativekey.ReadBackCheck.Verdict.PASS) {
            run.onPageConfirm(accountKey, accountKey, snap.eoa, System.currentTimeMillis())
        }
        return run.run(
            activeKnown = snap.eoa != null,
            // Re-read before each old-account removal (SNAP-02): a fresh snapshot compared with the page accountKey; a switch is account_mismatch.
            rereadBack = {
                network.conet.chat.nativekey.AccountCleanupWiring.readBackVerdict(accountKey, network.conet.chat.nativekey.AccountCleanupWiring.takeSnapshot { activePointerOf(ctx) })
            },
            payloadFields = fields,
            accountKey = accountKey,
            idempotencyKey = idempotencyKey,
            // v182 §202: the gate is real. The new account must be unlocked and its session ready (not locked, not loading, not timed out here).
            gateNotReady = newAccountKey == null || !network.conet.chat.nativekey.NativeSessionState.isReadyFor(newAccountKey.substringBefore(':')),
            newAccountKey = newAccountKey,
            newAccountReadable = readable,
            readBack = verdict,
        )
    }

    private fun pgpUpgradeRetryCommand(body: JSONObject) {
        val reqId = PgpDecryptInbound.reqIdOf(body)
        val keys = body.keys().asSequence().map { it.toString() }.toSet()
        if (keys.any { it in PGP_RESTORE_REFUSED }) { ack(reqId, false, error = "key_over_bridge_refused"); return }
        if (keys.any { it !in PGP_RESTORE_FIELDS }) { ack(reqId, false, error = "bad_request"); return }
        val ctx = appContext
        if (ctx == null) { ack(reqId, false, error = "not_ready"); return }
        val accountKey = body.optString("accountKey", "")
        io.execute {
            val state = try { NativeWallet.vault(ctx).state() } catch (_: Exception) { null }
            // Android has no passcode lock: a storage-derived Locked or no key is not_ready. A vault with no record may
            // still have its account in the two-state store; a v3 set that is not unlocked is not_ready.
            var storeAccount: StoreAwareAccount.Resolution.Account? = null
            val eoa = (state as? NativeWalletVault.State.Ready)?.eoa
                ?: if (state is NativeWalletVault.State.NoKey) {
                    (StoreAwareAccount.resolveOnDevice(ctx) as? StoreAwareAccount.Resolution.Account)?.also { storeAccount = it }?.eoa
                } else null
            if (eoa == null) { ack(reqId, false, error = "not_ready"); return@execute }
            val cut = accountKey.lastIndexOf(':')
            if (cut <= 0 || cut == accountKey.length - 1 || !accountKey.substring(0, cut).equals(eoa, ignoreCase = true)) {
                ack(reqId, false, error = "account_mismatch")
                return@execute
            }
            // One request per account at a time (0.2.30): a retry while a run is in flight is busy and changes nothing.
            val trigger = network.conet.chat.nativekey.KpgpUpgradeTrigger
            if (!trigger.claimForUserRetry(eoa)) { ack(reqId, false, error = "busy"); return@execute }
            // 25.52Y.64 PR-01: the ack is {type, reqId, ok: true, accepted: true} (no result object).
            emitEvent(JSONObject().put("type", "ack").put("reqId", reqId ?: JSONObject.NULL).put("ok", true).put("accepted", true))
            // The claim is always given back, whatever ends the run (an Error included).
            var given = false
            try {
                val result = try {
                    network.conet.chat.nativekey.KpgpUpgrade.fromDevice(
                        ctx, eoa, userClick = true, nowSec = System.currentTimeMillis() / 1000L, nativeConfirm = false, storeAccount = storeAccount,
                    )
                } catch (_: Exception) {
                    null
                }
                val code = result?.action ?: "pgp_migration_retry"
                given = true
                if (code == "keep_existing" || code == "upgraded_from_L" || code == "upgraded_from_chain" || code == network.conet.chat.nativekey.KpgpUpgrade.FIRST_IDENTITY_REGISTERED) trigger.settle(eoa)
                else trigger.release(eoa, System.currentTimeMillis())
                if (!code.startsWith("first_identity_")) emitEvent(JSONObject().put("type", "pgpUpgradeState").put("code", code))
                Log.i(TAG, "pgpUpgradeRetry result=$code")
            } finally {
                if (!given) trigger.release(eoa, System.currentTimeMillis())
            }
        }
    }

    /**
     * `chatRouteRegister` (25.52Y.61 第 2 至 4 项, 25.52Y.66): the native layer builds the registration, submits it itself, and confirms it on chain.
     * The page posts nothing. The answer is {code: "submitted"} on success and only a code on failure; no backup, signature or key field is returned.
     * The vault is read on the io executor only (never on the caller's thread). Route bases: the domain only until the IP roster is wired (see
     * [ROUTE_BASES]); the IP path is not yet live in this build.
     */
    private fun chatRouteRegisterCommand(body: JSONObject) {
        val reqId = PgpDecryptInbound.reqIdOf(body)
        val ctx = appContext
        val parsed = ChatRouteRegister.parse(body)
        if (parsed !is ChatRouteRegister.Parsed.Ok) {
            ack(reqId, false, error = (parsed as ChatRouteRegister.Parsed.Refused).code)
            return
        }
        if (ctx == null) { ack(reqId, false, error = "not_ready"); return }
        val request = parsed.request
        io.execute { registerRouteNative(ctx, reqId, request) }
    }

    private fun registerRouteNative(ctx: Context, reqId: Any?, request: ChatRouteRegister.Request) {
        val vault = NativeWallet.vault(ctx)
        val eoa = (try { vault.state() } catch (_: Exception) { null } as? NativeWalletVault.State.Ready)?.eoa
        if (eoa == null) { ack(reqId, false, error = "not_ready"); return }
        // A vault that cannot be unlocked is a storage-derived failure: not_ready (25.52CS.2). Android has no passcode lock (25.52GQ.3a).
        if (vault.unlock().also { it?.fill(0) } == null) { ack(reqId, false, error = "not_ready"); return }
        // One registration at a time per account: the first-identity coordinator and this command share the flight. A second caller is busy.
        if (!network.conet.chat.nativekey.IdentityRegisterFlight.tryEnter(eoa)) { ack(reqId, false, error = "busy"); return }
        try {
            registerRouteNativeLocked(ctx, reqId, request, vault, eoa)
        } finally {
            network.conet.chat.nativekey.IdentityRegisterFlight.exit(eoa)
        }
    }

    private fun registerRouteNativeLocked(
        ctx: Context,
        reqId: Any?,
        request: ChatRouteRegister.Request,
        vault: network.conet.chat.nativekey.NativeWalletVault,
        eoa: String,
    ) {
        var refusal: String? = null
        // The readback compares the identity of the submitted public armor (normalized, never the raw text) and the route key id.
        val submitted = network.conet.chat.nativekey.NativePgpBackup.strictBase64(request.publicKeyArmored)?.toString(Charsets.UTF_8)
            ?.let { network.conet.chat.nativekey.PgpPublicIdentity.parse(it) }
        val expected = submitted?.let { network.conet.chat.nativekey.RegistrationReadback.Expected(it.fingerprint, it.subkeyKeyId, request.routeKeyID) }
        val outcome = network.conet.chat.nativekey.ChatRouteSubmit.submit(
            bases = ROUTE_BASES,
            bodyFor = { _ ->
                val key = vault.unlock()
                val armor = try { NativeWallet.pgpFor(ctx, eoa).armorForMove() } catch (_: Exception) { null }
                try {
                    if (key == null) { refusal = "not_ready"; null } else {
                        val nonce = "0x" + ByteArray(16).also { java.security.SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
                        val iv = ByteArray(12).also { java.security.SecureRandom().nextBytes(it) }
                        when (val built = network.conet.chat.nativekey.ChatRouteRegister.build(
                            request = request,
                            wallet = eoa,
                            eoaPrivateKey = key,
                            pgpPrivateArmor = armor,
                            timestampMs = System.currentTimeMillis(),
                            nonce = nonce,
                            iv = iv,
                        )) {
                            is network.conet.chat.nativekey.ChatRouteRegister.Built.Refused -> { refusal = built.code; null }
                            is network.conet.chat.nativekey.ChatRouteRegister.Built.Ok -> network.conet.chat.nativekey.ChatRouteSubmit.bodyOf(built)
                        }
                    }
                } finally {
                    key?.fill(0)
                    armor?.fill(0)
                }
            },
            poster = network.conet.chat.nativekey.ChatRouteSubmit.HttpPoster,
            chain = if (expected != null) {
                network.conet.chat.nativekey.RegistrationReadback.check(expected, { network.conet.chat.nativekey.ProductionIdentityRead.read(eoa) })
            } else {
                network.conet.chat.nativekey.ChatRouteSubmit.ChainCheck { null }
            },
        )
        when (outcome) {
            is network.conet.chat.nativekey.ChatRouteSubmit.Outcome.Submitted -> {
                network.conet.chat.nativekey.FirstIdentityRegistered.record(eoa, request.routeKeyID)
                refreshSessionRouteAfterVerifiedRegistration(ctx, eoa)
                // Unconditional on the refresh's own early returns (r2 M3): a pending session of this account is re-armed.
                kickPendingSession(ctx, eoa)
                ack(reqId, true, result = JSONObject().put("code", "submitted"))
            }
            is network.conet.chat.nativekey.ChatRouteSubmit.Outcome.UnverifiedSubmit -> ack(reqId, false, error = "unverified_submit")
            is network.conet.chat.nativekey.ChatRouteSubmit.Outcome.NetworkUnavailable -> ack(reqId, false, error = "network_unavailable")
            is network.conet.chat.nativekey.ChatRouteSubmit.Outcome.Conflict -> ack(reqId, false, error = "registration_conflict")
            is network.conet.chat.nativekey.ChatRouteSubmit.Outcome.Refused ->
                ack(reqId, false, error = refusal ?: outcome.code)
        }
    }

    /**
     * `accountCreateRegister`. The page gives the BeamioTag and the user's password; the native layer
     * checks the registry at one block, signs and seals the `/api/addUser` payload and answers it for the page to forward (the native layer never POSTs).
     * The password is read once into a byte array, used for the sealing, zeroed, and never logged: the log line holds the request's length fields only.
     * The command is available in every build and has no build switch; it does not depend on a first-identity switch, which no longer exists (since 0.2.34 the first-identity state is sent in every build).
     */
    private fun accountCreateRegisterCommand(body: JSONObject) {
        val reqId = PgpDecryptInbound.reqIdOf(body)
        fun fail(code: String, reason: String? = null) {
            val payload = JSONObject().put("type", "ack").put("reqId", reqId ?: JSONObject.NULL).put("ok", false).put("error", code)
            reason?.let { payload.put("reason", it) }
            emitEvent(payload)
            Log.i(TAG, "accountCreateRegister result=$code")
        }
        val request = when (val parsed = network.conet.chat.nativekey.AccountRegisterCommand.parse(body)) {
            is network.conet.chat.nativekey.AccountRegisterCommand.Parsed.Refused -> return fail(parsed.code)
            is network.conet.chat.nativekey.AccountRegisterCommand.Parsed.Ok -> parsed
        }
        // The log holds the lengths only, never a value.
        Log.i(TAG, "accountCreateRegister reqId=$reqId tagLen=${request.tag.length} passwordLen=${request.password.length}")
        val ctx = appContext ?: return fail("not_ready")
        val password = request.password.toByteArray(Charsets.UTF_8)
        io.execute {
            val outcome = try {
                network.conet.chat.nativekey.AccountRegisterCommand.run(
                    request.tag,
                    password,
                    { network.conet.chat.nativekey.AccountRegisterCommand.productionMaterial(ctx) },
                    { name -> network.conet.chat.nativekey.AccountRegisterCommand.productionRegistry(name) },
                )
            } catch (_: Exception) {
                network.conet.chat.nativekey.AccountRegisterCommand.Outcome("not_ready", null)
            } finally {
                password.fill(0)
            }
            if (outcome.ok) {
                emitEvent(JSONObject().put("type", "ack").put("reqId", reqId ?: JSONObject.NULL).put("ok", true).put("result", outcome.result))
                Log.i(TAG, "accountCreateRegister result=ok")
            } else {
                fail(outcome.error ?: "not_ready", outcome.reason)
            }
        }
    }

    /** The read-only chain check of a registration (25.52Y.63 第 3 项): true when the directory holds [keyId], false when not, null when unreadable. */
    private fun chainRegisteredFor(eoa: String, keyId: String): Boolean? {
        val chain = network.conet.chat.nativekey.AddressPgpChain.readSingle(eoa) { ep ->
            network.conet.chat.nativekey.AddressPgpRead.HttpRpc(ep.url, ep.timeoutMs)
        }
        if (!chain.chainReadable()) return null
        val id = chain.identity() ?: return false
        return id.subkeyKeyId.equals(keyId, ignoreCase = true)
    }

    private fun pgpIdentityCreateWaiting(body: JSONObject) {
        val reqId = PgpDecryptInbound.reqIdOf(body)
        emitEvent(
            JSONObject().put("type", "pgpIdentityCreateResult").put("reqId", reqId ?: JSONObject.NULL)
                .put("code", "waiting_registration"),
        )
    }

    /**
     * A derivation command (W2 to W4, C5). The account key is unlocked for the call and cleared after it. Only the value the spec
     * allows across the bridge is sent. A true lock answers `locked`; an unreadable wallet state or unlock answers `not_ready` with a
     * reason (25.52Y.84), and the key is not read.
     */
    private fun derivationCommand(body: JSONObject, run: (ByteArray, String) -> NativeDerivationCommands.Outcome) {
        val reqId = PgpDecryptInbound.reqIdOf(body)
        val outcome = withUnlockedAccount(run)
        emitEvent(derivationAck(reqId, outcome))
    }

    private fun withUnlockedAccount(body: (ByteArray, String) -> NativeDerivationCommands.Outcome): NativeDerivationCommands.Outcome {
        val ctx = appContext ?: return NativeDerivationCommands.Outcome.fail(NativeDerivationCommands.LOCKED)
        val vault = NativeWallet.vault(ctx)
        return NativeDerivationCommands.withKey(
            state = { try { vault.state() } catch (_: Exception) { null } },
            unlock = { try { vault.unlock() } catch (_: Exception) { null } },
            body = body,
        )
    }

    private fun derivationAck(reqId: Any?, outcome: NativeDerivationCommands.Outcome): JSONObject {
        val payload = JSONObject().put("type", "ack").put("reqId", reqId ?: JSONObject.NULL).put("ok", outcome.ok)
        if (outcome.ok) {
            outcome.result?.let { payload.put("result", it) }
        } else {
            payload.put("error", outcome.error)
            outcome.reason?.let { payload.put("reason", it) }
        }
        return payload
    }

    /**
     * `identityPublic` (spec r3ae §25.48): the public account material. G0 `no_key` and G1 `not_ready` are answered before the
     * payload is read; in G2 the input is checked, then the result is built from the native public facts only. A refused
     * credential field is logged by name only.
     */
    private fun identityPublicCommand(body: JSONObject) {
        val reqId = PgpDecryptInbound.reqIdOf(body)
        val ctx = appContext
        val reply = if (ctx == null) {
            IdentityPublic.Reply(IdentityPublic.NOT_READY, null)
        } else {
            val snap = NativeWallet.vault(ctx).snapshotState()
            if (snap == null) {
                scheduleSnapshotRefresh(ctx)
                ack(reqId, false, error = NoKeyGate.NOT_READY)
                return
            }
            var gate = NoKeyGate.gateOf(snap, NativeSessionState.isReady(), keyOnly = NativeWallet.vault(ctx).snapshotKeyOnly())
            // 0.2.30: a vault with no record may still have its account in the two-state store (store-primary rule). Only that case is widened:
            // a plain set is G2; a v3 set that is not unlocked, or a store that cannot be read, is G1 (`not_ready`), never `no_key`.
            if (gate == NoKeyGate.Gate.G0) {
                when (val r = StoreAwareAccount.resolveOnDevice(ctx)) {
                    is StoreAwareAccount.Resolution.Account -> gate = NoKeyGate.Gate.G2
                    is StoreAwareAccount.Resolution.NotReady -> {
                        notReadyAck(reqId, r.reason)
                        return
                    }
                    StoreAwareAccount.Resolution.NoKey -> Unit
                }
            }
            IdentityPublic.answer(
                gate,
                { body.keys().asSequence().map { it.toString() }.toList() },
                reqId,
                identityPublicSource(ctx),
            )
        }
        reply.refused?.let { Log.w(TAG, "identityPublic refused field: $it") }
        emitEvent(IdentityPublic.ackPayload(reqId, reply))
    }

    /**
     * The native source of identityPublic. The account is the session's. The PGP record is not read here yet, so the PGP part is
     * `NotRead` and `pgpReady` stays false. That is not an error, and it is not "no identity" (§25.48.9, §25.30.3). The session's
     * PGP copies come from the PWA's init, and are not used here.
     */
    private fun identityPublicSource(app: Context): IdentityPublic.Source = network.conet.chat.nativekey.SnapshotIdentitySource(
        // A session that does not own the wallet (a stale one of another account) answers for no account: not_ready (r2 R2-4 ④, P3).
        eoaOf = { currentSession()?.takeIf { sessionOwnsWallet(it) }?.eoa },
        // The public identity comes from the in-memory snapshot (PublicIdentitySnapshot), never from an open of the record on this
        // thread. With no valid entry the answer is not_ready and one refresh is asked for on the warm-up thread.
        factsOf = { publicIdentityFacts(app) },
        // The route's public armor: the session's own (from the page's init), else the route a first identity of this account was read back on
        // (the roster node of that route key id), else the route the shipped store holds. Never an empty placeholder.
        routeArmorOf = {
            currentSession()?.ownRouteArmoredPublicKey?.takeIf { it.isNotEmpty() } ?: run {
                val eoa = currentSession()?.eoa?.takeIf { it.isNotEmpty() }
                val fromRoster = if (eoa != null) {
                    val roster = try {
                        BeamioChatPgpStore.loadSiNodes(app).map { it.domain to it.armoredPublicKey }
                    } catch (_: Exception) {
                        emptyList()
                    }
                    network.conet.chat.nativekey.FirstIdentityRegistered.routeArmor(eoa, roster)
                } else {
                    null
                }
                fromRoster ?: try {
                    // add6 (J753 ②): the route of the session's own account group; no session account is no route (null).
                    eoa?.let { BeamioChatPgpStore.loadRouteForAccount(app, it).takeIf { route -> route.isNotEmpty() } }
                } catch (_: Exception) {
                    null
                }
            }
        },
        // 25.48.4, 25.52Y.90: any K_pgp on the device. An unreadable store gives null (unknown), never false.
        kPresentOf = {
            try {
                network.conet.chat.nativekey.AccountPgpK.forDevice(app).existsAny()
            } catch (_: Exception) {
                null
            }
        },
    )

    /**
     * The valid snapshot entry for the session's account, or null (and one refresh asked for). Only plain file reads happen here: the signature of the
     * record and marker. The Keystore is never opened on the caller's thread.
     */
    private fun publicIdentityFacts(app: Context): network.conet.chat.nativekey.PublicIdentitySnapshot.Facts? {
        val eoa = currentSession()?.eoa?.takeIf { it.isNotEmpty() } ?: return null
        val vault = NativeWallet.pgpFor(app, eoa)
        return when (val l = network.conet.chat.nativekey.PublicIdentitySnapshot.lookup(eoa, vault.fileSignature())) {
            is network.conet.chat.nativekey.PublicIdentitySnapshot.Lookup.Hit -> l.facts
            network.conet.chat.nativekey.PublicIdentitySnapshot.Lookup.Miss -> {
                network.conet.chat.nativekey.VaultWarmUp.warmIdentity(app, eoa)
                null
            }
        }
    }

    /**
     * `provisionIdentity` (spec 25.19.2): public material only. Any wallet or PGP private field is refused.
     * The reply is `{ready, eoa}`; `ready` is true only when the native vault holds this account's key with a
     * passed readback. The module stores nothing from this call.
     */
    private fun provisionIdentity(body: JSONObject) {
        val reqId = echoId(body)
        val p = body.optJSONObject("payload") ?: body
        // The contract refuses key material and non-canonical input before anything else is read.
        val checked = IdentityProvisionContract.validate(IdentityProvisionContract.Command.PROVISION_IDENTITY, p)
        if (checked is IdentityProvisionContract.Result.Reject) {
            Log.w(TAG, "provisionIdentity refused: ${checked.error}")
            ack(reqId, false, error = checked.error)
            return
        }
        val eoa = (checked as IdentityProvisionContract.Result.Accept).eoa
        val ctx = appContext ?: run {
            ack(reqId, false, error = "not_initialised")
            return
        }
        // An unreadable stored wallet is unknown: provisionIdentity answers not_ready and writes nothing (25.52CS.2).
        // 2026-11-20 (G-LR-2): the legacy report reader is injected here, before any adoption; the reader itself stays at this site.
        NativeWallet.legacyReportReader = { legacyReportOf(it) }
        runCatching { NativeWallet.migrateLegacy(ctx) }.onFailure {
            ack(reqId, false, error = NoKeyGate.NOT_READY)
            return
        }
        // 25.52Y.75: the snapshot. Unknown is not_ready: an absent or unknown vault must never look like "no key" (25.52CS.2).
        val snapState = NativeWallet.vault(ctx).snapshotState()
        if (snapState == null) {
            scheduleSnapshotRefresh(ctx)
            ack(reqId, false, error = NoKeyGate.NOT_READY)
            return
        }
        val vaultEoa = (snapState as? NativeWalletVault.State.Ready)?.eoa
        val state = IdentityProvisionContract.nativeKeyState(vaultEoa, eoa)
        val result = IdentityProvisionContract.readyResponse(eoa, state)
        Log.i(TAG, "identity provisioned ready=${result.optBoolean("ready")}")
        ack(reqId, true, result = result)
    }

    /**
     * `nativeIdentityCheck {eoa}` (rev2 §4, v43 §47.2): the same-phrase check on this device. Only the public EOA comes in; no phrase, key or derived
     * secret is read from the payload or returned. Locked native answers `locked` (v42 §45.3).
     */
    private fun nativeIdentityCheckCommand(body: JSONObject) {
        val reqId = echoId(body)
        when (val a = network.conet.chat.nativekey.NativeIdentityCheck.answer(body, NativeSessionState.readyEoa())) {
            is network.conet.chat.nativekey.NativeIdentityCheck.Answer.Match ->
                ack(reqId, true, result = JSONObject().put("match", a.match))
            is network.conet.chat.nativekey.NativeIdentityCheck.Answer.Refused ->
                ack(reqId, false, error = a.code)
        }
    }

    /**
     * `uiLockState {locked}` (v42 §46.1): the page reports a UI lock. The SDK accepts the report and acts on it only as [uiLockState] does
     * (the UI owns the lock). A non-boolean or missing field is bad_request. The native session is not touched.
     */
    private fun uiLockStateCommand(body: JSONObject) {
        val reqId = echoId(body)
        val allowed = setOf("type", "reqId", "locked")
        if (body.keys().asSequence().any { it !in allowed }) return ack(reqId, false, error = "bad_request")
        val locked = body.opt("locked") as? Boolean ?: return ack(reqId, false, error = "bad_request")
        uiLockState(locked)
        ack(reqId, true)
    }

    /** Installs the no-key answer provider of the sign broker: the answer follows the vault state (v187 §207.1), never the session alone. */
    private fun installSignAbsentAnswer(ctx: Context) {
        // The published snapshot only (never the keystore on the caller's thread): unknown or being written is not_ready.
        BeamioConetChatSignBroker.setAbsentAnswer {
            BeamioConetChatSignBroker.absentAnswerOfSnapshot(NativeWallet.vault(ctx).snapshotState())
        }
    }

    /**
     * Shell call API (not a bridge command, 2026-11-21): forgets the temporary channel key of [sid] when a call ends. The shell calls it once for
     * each channel sid it holds when its ActiveCall ends. Idempotent; a sid with no key is a no-op. Long-term keys are not touched.
     */
    fun forgetVoiceChannel(sid: String) {
        if (!network.conet.chat.nativekey.VoiceEphemeral.isAccountBoundSid(sid))
            network.conet.chat.nativekey.VoiceChannelKeys.forget(sid)
    }

    /**
     * Shell call API (v105 §112.3, 2026-11-21): prepares this call's temporary wallet and channel keys (CSPRNG, never derived). Returns
     * `{ok:true, channel:{...}}` or `{ok:false, error}` with not_ready, keygen_failed or bad_request. Private material never leaves the native layer.
     */
    fun voiceEphemeralPrepare(role: String, sid: String, needPgp: Boolean): JSONObject {
        val owner = currentSession()?.eoa?.takeIf { it.isNotBlank() } ?: NativeSessionState.readyEoa()
        if (appContext == null || owner == null || NativeSessionState.readyEoa() != owner)
            return JSONObject().put("ok", false).put("error", network.conet.chat.nativekey.VoiceEphemeral.NOT_READY)
        return network.conet.chat.nativekey.VoiceEphemeral.prepareForAccount(owner, role, sid, needPgp)
    }

    /** Shell call API (v105 §112.4): forgets the temporary material of [sid] at call end. Idempotent: `{ok:true}`. */
    fun voiceEphemeralForget(sid: String): JSONObject =
        network.conet.chat.nativekey.VoiceEphemeral.forgetForAccount(
            currentSession()?.eoa?.takeIf { it.isNotBlank() } ?: NativeSessionState.readyEoa(), sid,
        )

    /** Native call (v113 §132, not a bridge command): the temporary wallet signature over [text] for [sid]. */
    fun voiceEphemeralTempSig(sid: String, text: String): JSONObject = network.conet.chat.nativekey.VoiceEphemeral.tempSig(sid, text)

    /** Native call (v113 §132, not a bridge command): decrypts the inner armor [armor] with the temporary PGP key of [sid]. */
    fun voiceEphemeralDecryptInner(sid: String, armor: String): JSONObject = network.conet.chat.nativekey.VoiceEphemeral.decryptInner(sid, armor)

    /** Host-only r4 accept creation after matching unlock ACK, resume intent and authorize. */
    fun voiceV4CreateAccept(
        offer: JSONObject, evPrepared: JSONObject, eVPrepared: JSONObject, evRelay: String, eVRelay: String,
        nowMs: Long, notAfter: Long, maxBytes: Long, maxSeconds: Long,
    ): JSONObject {
        val owner = currentSession()?.eoa?.takeIf { it.isNotBlank() } ?: NativeSessionState.readyEoa()
        if (owner == null || !NativeSessionState.isReadyFor(owner) || !BeamioConetChatSignBroker.hasNativeSigner())
            return JSONObject().put("ok", false).put("error", "not_ready")
        return VoiceV4AcceptFactory.create(offer, evPrepared, eVPrepared, evRelay, eVRelay, owner, nowMs,
            notAfter, maxBytes, maxSeconds) { BeamioConetChatSignBroker.signVoiceV4ForAccount(owner, it) }
    }

    /**
     * The shell hands over an incoming offer it has verified (the push cold path), so the SDK judges the caller's key. [callerEoa] is the
     * verified offer's `from`. The verdict goes to [callKeyVerdictObserver]; nothing is returned and nothing blocks. The SDK has not verified the
     * offer itself here, so this entry is never released offline.
     */
    fun beginIncomingCallKeyJudgement(callId: String, sessionId: String, callerEoa: String) {
        val ctx = appContext ?: return
        val s = currentSession() ?: return
        val now = System.currentTimeMillis()
        val epoch = network.conet.chat.nativekey.CallKeyStore.epochOf(s.eoa)
        network.conet.chat.nativekey.CallKeyJudgeFlow.shared.request(
            s.eoa, callId, sessionId, callerEoa,
            network.conet.chat.nativekey.CallKeyJudgeFlow.keepUntil(null, null, now), now,
            network.conet.chat.nativekey.CallKeyJudgeFlow.incomingWork(ctx, callerEoa, s.eoa, epoch),
            onFirst = { v ->
                // The shell hands over no offer, so no createdAt is known here. A deny waits in the pending notes until the offer is seen.
                network.conet.chat.nativekey.CallKeyNotes.onFirstVerdict(
                    ctx, s.eoa, callId, sessionId, callerEoa, null, epoch, v, now,
                ) { keyNoteSinkFor(s.eoa) }
            },
        ) { }
    }

    /** The key-judgement note sink of [eoa]'s history when that account is the current session; null otherwise. */
    internal fun keyNoteSinkFor(eoa: String): network.conet.chat.nativekey.CallKeyNotes.Sink? =
        currentSession()?.takeIf { it.eoa == eoa }?.history?.let { network.conet.chat.nativekey.CallKeyNotes.sinkFor(it) }

    /** Host lifecycle hooks: chat controls stop applying once CVC2 channels are active. */
    fun voiceV4MarkActive(callId: String, sessionId: String) = VoiceV4CallStage.markActive(callId, sessionId)
    fun voiceV4MarkEnded(callId: String, sessionId: String) = VoiceV4CallStage.markEnded(callId, sessionId)

    // ---- native calls. nativeIdentityCheck and uiLockState are also bridge commands (table-T v3, v42 §46, v43 §47). The bridge handler of
    // nativeIdentityCheck answers through NativeIdentityCheck.answer, as the public function does; the bridge handler also refuses extra fields.
    // uiLockState's bridge handler calls the public uiLockState(locked). The registration
    // functions (incomingCallBind, incomingCallUnbind, incomingCallAuthorizeAnswer) are not bridge commands. ----

    /**
     * Answers through NativeIdentityCheck.answer, as the bridge command nativeIdentityCheck does (v45 §50): does [eoa] equal the unlocked native account? `{ok:true, match}` on success;
     * `{ok:false, error:"locked"}` when the native session is locked, `{ok:false, error:"bad_request"}` for a malformed EOA. Only the public EOA comes in.
     */
    fun nativeIdentityCheck(eoa: String): JSONObject =
        when (val a = network.conet.chat.nativekey.NativeIdentityCheck.answer(JSONObject().put("eoa", eoa), NativeSessionState.readyEoa())) {
            is network.conet.chat.nativekey.NativeIdentityCheck.Answer.Match -> JSONObject().put("ok", true).put("match", a.match)
            is network.conet.chat.nativekey.NativeIdentityCheck.Answer.Refused -> JSONObject().put("ok", false).put("error", a.code)
        }

    /**
     * Shared with the bridge command uiLockState (v42 §46.1): the page's UI lock. The SDK keeps no UI reading: the UI owns the lock, the passcode and
     * the chat access. A UI lock does not clear the native session, the listen or the stored keys. It drops only the opened decryption key in memory;
     * a locked account still receives calls, so the next inbound message opens the stored record again.
     */
    fun uiLockState(locked: Boolean) {
        if (locked) network.conet.chat.nativekey.InboundKeyCache.invalidate()
    }

    /** Native call: the incoming-call registration (addenda 13, 14). Refuses a malformed callId or EOA; returns true when registered. */
    fun incomingCallBind(callId: String, eoa: String): Boolean = network.conet.chat.passcode.IncomingCalls.registry.incomingCallBind(callId, eoa)

    /** Native call: removes the registration when [callId] is the registered call. */
    fun incomingCallUnbind(callId: String) = network.conet.chat.passcode.IncomingCalls.registry.incomingCallUnbind(callId)

    /** Native call: the pre-signing decision. Returns "allow" or "deny"; anything unknown is deny. */
    fun incomingCallAuthorizeAnswer(callId: String, currentAccount: String): String =
        network.conet.chat.passcode.IncomingCalls.registry.incomingCallAuthorizeAnswer(callId, currentAccount)


    // ---- call layer entry (no page involved) ----------------------------------------------

    /**
     * Native call layer: a call push arrived, a call rings or is up, or the app
     * came to the foreground. Opens / resumes the mailbox listen from the stored
     * identity. Same as [startFromStore].
     */
    fun wake(context: Context, reason: String): Boolean {
        // The native wake is always WAKE: it never creates a pending session, whatever its reason string says (r2 R2-2).
        return startFromStoreInner(context, reason, StartTrigger.WAKE)
    }

    /** Native call layer: the call is over. Applies an owed background pause now. */
    fun release(reason: String) {
        main.post {
            if (pauseOwed && keepListenWhile?.invoke() != true) {
                Log.i(TAG, "released ($reason); owed pause applied")
                requestPause()
            }
        }
    }

    // ---- send ---------------------------------------------------------------------

    /**
     * [bound] is set only for a send the module makes itself (the sender receipt): it belongs to that session, answers nobody (no ack to the page,
     * the result goes to the log) and is dropped at each step once that session is no longer the current one (identity clear, account switch).
     */
    private fun handleSend(body: JSONObject, bound: Session? = null, done: (() -> Unit)? = null) {
        val reqId = echoId(body)
        val inst = ShellInstanceEcho.markOf(body)
        val ctx = appContext
        val s = currentSession()
        val to = body.optJSONObject("to")
        // The answer: to the page for its own send, to the log for a receipt.
        fun fail(code: String) {
            if (bound != null) {
                Log.i(TAG, "[send] kind=receipt ok=0 error=$code")
                done?.invoke()
            } else {
                ack(reqId, false, error = code, shellInst = inst)
            }
        }
        val ownerGeneration = s?.walletGeneration
        fun stale(): Boolean = s == null || !sessionOwnsWallet(s) ||
            (bound != null && (bound.destroyed || currentSession() !== bound)) ||
            (ownerGeneration != null && s.walletGeneration != ownerGeneration)
        if (ctx == null || s == null || to == null || (bound != null && s !== bound)) {
            fail("not_ready")
            return
        }
        if (stale()) { fail("session_ended"); return }
        val payload = body.optString("payload", "")
        val sendId = body.optString("sendId", "").ifBlank { UUID.randomUUID().toString() }
        val noPush = body.optBoolean("beamioNoPush", false)
        val userPgp = to.optString("userPublicKeyArmored", "").trim()
        val mailboxRoute = to.optString("routerArmoredPublicKey", "").trim()
        if (!userPgp.contains("BEGIN PGP PUBLIC KEY")) {
            fail("missing_recipient_pgp")
            return
        }
        // Every send is wrapped to the recipient's mailbox route key, so the entry
        // never sees the recipient key ID. Without that route: not sent.
        if (!mailboxRoute.contains("BEGIN PGP PUBLIC KEY")) {
            fail("recipient_mailbox_unknown")
            return
        }
        // Record the peer mailbox key before OutgoingGuard so accept/relay checks can exclude both parties.
        VoiceV4Wire.recordPeerRouteArmor(to.optString("eoaAddress", ""), mailboxRoute)
        VoiceV4OutgoingGuard.check(payload, s.eoa, to.optString("eoaAddress", ""), System.currentTimeMillis())?.let {
            fail(it)
            return
        }
        val host = BeamioOpenPgpHost.shared(ctx)
        BeamioConetChatSignBroker.requestEip191(payload) { signResult ->
            val signature = signResult.getOrElse {
                fail(it.message ?: "sign_failed")
                return@requestEip191
            }
            if (stale()) {
                fail("session_ended")
                return@requestEip191
            }
            val envelope = JSONObject()
                .put("timestamp", System.currentTimeMillis())
                .put("text", payload)
                .put("from", s.eoa)
                .put("signMessage", signature)
            host.encryptUtf8JsonBase64(envelope.toString(), userPgp) { enc ->
                val armor = enc.getOrElse {
                    fail(it.message ?: "encrypt_failed")
                    return@encryptUtf8JsonBase64
                }
                val finish = { finalArmor: String ->
                    io.execute {
                        if (stale()) {
                            fail("session_ended")
                        } else {
                            val ok = postToEntries(ctx, finalArmor, mailboxRoute, s)
                            if (bound != null) {
                                Log.i(TAG, "[send] kind=receipt ok=${if (ok) 1 else 0}")
                                done?.invoke()
                            } else {
                                ack(reqId, true, result = JSONObject().put("sent", ok).put("sendId", sendId), shellInst = inst)
                            }
                        }
                    }
                }
                host.wrapArmorToMailboxWork(armor, mailboxRoute, noPush) { wrapped ->
                    if (stale()) { fail("session_ended"); return@wrapArmorToMailboxWork }
                    wrapped.fold(
                        onSuccess = { finish(it) },
                        onFailure = { fail(it.message ?: "wrap_failed") },
                    )
                }
            }
        }
    }

    private fun handleGroup(body: JSONObject) {
        val reqId = echoId(body)
        val inst = ShellInstanceEcho.markOf(body)
        val ctx = appContext
        val s = currentSession()
        val request = body.optJSONObject("request")
        val members = request?.optJSONObject("roster")?.optJSONArray("members")
        if (ctx == null || s == null || request == null || members == null || members.length() == 0) {
            // Roster / tombstone requests without members are acknowledged as a no-op.
            ack(reqId, true, result = JSONObject().put("ok", true), shellInst = inst)
            return
        }
        val ownerGeneration = s.walletGeneration
        if (!sessionOwnsWallet(s)) { ack(reqId, false, error = "not_ready", shellInst = inst); return }
        val text = request.optString("body", "").ifBlank { request.optString("text", "") }
        val groupId = request.optString("groupId", "")
            .ifBlank { request.optJSONObject("roster")?.optString("groupId", "").orEmpty() }
        val host = BeamioOpenPgpHost.shared(ctx)
        BeamioConetChatSignBroker.requestEip191(text) { signResult ->
            if (!sessionOwnsWallet(s) || s.walletGeneration != ownerGeneration || currentSession() !== s) {
                ack(reqId, false, error = "not_ready", shellInst = inst)
                return@requestEip191
            }
            val signature = signResult.getOrElse {
                ack(reqId, false, error = "group_sign_failed", shellInst = inst)
                return@requestEip191
            }
            val envelope = JSONObject()
                .put("timestamp", System.currentTimeMillis())
                .put("text", text)
                .put("from", s.eoa)
                .put("signMessage", signature)
                .put("groupId", groupId)
            io.execute {
                var delivered = 0
                val latch = CountDownLatch(members.length())
                for (i in 0 until members.length()) {
                    val member = members.optJSONObject(i)
                    val pgp = member?.optString("userPublicKeyArmored", "")
                        ?.ifBlank { member.optString("pgpPublicKeyArmored", "") }.orEmpty()
                    val route = member?.optString("routerArmoredPublicKey", "").orEmpty()
                    // Wrapped to the member's mailbox: no route, no delivery.
                    if (!pgp.contains("BEGIN PGP PUBLIC KEY") || !route.contains("BEGIN PGP PUBLIC KEY")) {
                        latch.countDown()
                        continue
                    }
                    host.encryptUtf8JsonBase64(envelope.toString(), pgp) { enc ->
                        val userArmor = enc.getOrNull()
                        if (userArmor == null) {
                            latch.countDown()
                            return@encryptUtf8JsonBase64
                        }
                        host.wrapArmorToMailboxWork(userArmor, route, false) { wrapped ->
                            io.execute {
                                try {
                                    val armor = wrapped.getOrNull()
                                    if (armor != null && postToEntries(ctx, armor, route, s)) {
                                        synchronized(this) { delivered += 1 }
                                    }
                                } finally {
                                    latch.countDown()
                                }
                            }
                        }
                    }
                }
                latch.await(60, TimeUnit.SECONDS)
                ack(reqId, true, result = JSONObject().put("delivered", delivered).put("members", members.length()), shellInst = inst)
            }
        }
    }

    // ---- presence / native wake ---------------------------------------------------

    private fun handleQueryPresence(body: JSONObject) {
        val reqId = echoId(body)
        val s = currentSession()
        if (s == null) {
            ack(reqId, false, error = "not_ready")
            return
        }
        val contacts = body.optJSONArray("contacts")?.let { objects(it) }.orEmpty()
        if (contacts.isEmpty()) {
            ack(reqId, true, result = JSONObject())
            return
        }
        io.execute {
            val result = JSONObject()
            val latch = CountDownLatch(contacts.size)
            for (c in contacts) {
                val target = normalizeAddress(c.optString("address", "").ifBlank { c.optString("eoaAddress", "") })
                val route = c.optString("routerArmoredPublicKey", "")
                if (target.isEmpty() || !route.contains("BEGIN PGP PUBLIC KEY")) {
                    latch.countDown()
                    continue
                }
                postSignedMailboxCommand(
                    s, route,
                    JSONObject().put("command", "wallet_online_query").put("targetWallet", target),
                ) { ok, json ->
                    try {
                        if (ok && json != null && json.optBoolean("ok", false)) {
                            val online = json.optBoolean("online", false)
                            synchronized(result) { result.put(target, online) }
                            emitEvent(
                                JSONObject().put("type", "event:presence").put(
                                    "payload",
                                    JSONObject().put("wallet", target).put("online", online).put("ok", true),
                                ),
                            )
                        }
                    } finally {
                        latch.countDown()
                    }
                }
            }
            latch.await(30, TimeUnit.SECONDS)
            ack(reqId, true, result = result)
        }
    }

    private fun handleQueryNativeWake(body: JSONObject) {
        val reqId = echoId(body)
        val s = currentSession()
        val contact = body.optJSONObject("contact")
        if (s == null || contact == null) {
            ack(reqId, false, error = "not_ready")
            return
        }
        val target = normalizeAddress(contact.optString("address", "").ifBlank { contact.optString("eoaAddress", "") })
        val route = contact.optString("routerArmoredPublicKey", "")
        if (target.isEmpty() || !route.contains("BEGIN PGP PUBLIC KEY")) {
            ack(reqId, false, error = "bad_native_wake")
            return
        }
        postSignedMailboxCommand(
            s, route,
            JSONObject().put("command", "wallet_native_wake_query").put("targetWallet", target),
        ) { ok, json ->
            if (ok && json != null && json.optBoolean("ok", false)) {
                ack(
                    reqId, true,
                    result = JSONObject().put("ok", true).put("wallet", target)
                        .put("nativeWakeable", json.optBoolean("nativeWakeable", false)),
                )
            } else {
                ack(reqId, true, result = JSONObject().put("ok", false).put("wallet", target))
            }
        }
    }

    // ---- history ------------------------------------------------------------------

    /** Unbounded historyRead calls since start. Phase one (interface spec v0.2 12.2): counted, never refused. */
    private val unboundedHistoryReads = java.util.concurrent.atomic.AtomicInteger(0)

    // ---- J71, J72 and the F-round (protocol item 4, commit 6): a history request waits for its end event and is never answered not ready. The wait
    // rules are in HistoryWait.kt; this module supplies the session, the stores and the events.

    private val historyCore = HistoryWaitCore<Session>(
        post = { task -> MainPoster.post { task() } },
        currentOwner = { currentSession() },
        isDestroyed = { it.destroyed },
        storeOf = { s -> s.history?.let { BeamioHistoryStore(it) } },
        warmOf = { s -> s.warmHistory?.let { BeamioHistoryStore(it) } },
        emitRows = { peer, entries, isTail -> emitHistoryBuffer(peer, entries, isTail) },
        renderPage = { page -> pageJson(page) },
        onItemFailed = { t -> Log.w(TAG, "history wait item failed: ${t.javaClass.simpleName}") },
    )

    /** The waiting requests of the wait core. The init body names it (pinned by SHA-256): keep the name. */
    private val historyParking: HistoryParkRegistry<Session> get() = historyCore.registry

    /** Commands whose not-ready answer becomes a wait (J71 ②). historyListConversations keeps its answer (PM Q5). */
    private val HISTORY_WAIT_COMMANDS: Set<String> = setOf("historyRead", "historyLoad", "historyLoadOlder", "historyOpenConversation")

    private fun drainParkedHistory() = historyCore.drain()

    private fun emitHistoryBuffer(peer: String, entries: List<BeamioConetChatHistoryStore.Entry>, isTail: Boolean) {
        emitEvent(
            JSONObject().put("type", "event:historyBuffer").put(
                "payload",
                JSONObject()
                    .put("peer", peer)
                    .put("entries", JSONArray().also { arr -> entries.forEach { arr.put(it.toJson()) } })
                    .put("isTail", isTail),
            ),
        )
    }

    private fun historyReply(reqId: Any): (Boolean, Any?, String?) -> Unit = { ok, result, error ->
        ack(reqId, ok, result = result, error = error)
    }

    /**
     * The facts the gate reads for a history request now (N2, N3). They mirror the history branches of handleCommandInner: the blocked redo, the
     * storage checks, the G0 store check and the gate answer. An unknown snapshot schedules its refresh, as the first read does.
     */
    private fun historyFacts(ctx: Context, type: String): HistoryFacts {
        // The adoption state is read before the snapshot, as before; the facts themselves are built by the pure HistoryGateFacts.of (parity, F).
        val adoptionSettled = NativeWallet.isLegacyWalletAdoptionSettled()
        val adoptionInFlight = NativeWallet.isLegacyWalletAdoptionInFlight()
        val snapFlag = NativeWallet.vault(ctx).snapshotWithKeyOnly()
        if (snapFlag?.state == null) scheduleSnapshotRefresh(ctx)
        return HistoryGateFacts.of(
            type = type,
            redoBlocked = clearRedoBlocked,
            snap = snapFlag?.state,
            keyOnly = snapFlag?.keyOnly == true,
            sessionReady = NativeSessionState.isReady(),
            readyEoa = NativeSessionState.readyEoa(),
            adoptionSettled = adoptionSettled,
            adoptionInFlight = adoptionInFlight,
            storeNow = { storeCurrentOf(ctx) },
        )
    }

    /** The gate verdict of a history request now. A parked CLEAR wait drives its own redo, so it never waits for a later command (N3). */
    private fun historyVerdict(ctx: Context, type: String): HistoryVerdict {
        val verdict = HistoryWaitJudge.judge(historyFacts(ctx, type))
        if (verdict is HistoryVerdict.Park && verdict.wait == HistoryParkRegistry.Wait.CLEAR) scheduleClearRedo(ctx)
        // F4: a gate wait (unknown snapshot or open adoption) asks for the snapshot to be refreshed, so the drain can judge it again.
        if (verdict is HistoryVerdict.Park && verdict.gate) scheduleSnapshotRefresh(ctx)
        return verdict
    }

    private val clearRedoRetryQueued = java.util.concurrent.atomic.AtomicBoolean(false)

    /** One background redo at a time, on the migrate worker (the redo does disk IO). Its success drains the waiting history requests. */
    private fun scheduleClearRedo(ctx: Context) {
        if (!clearRedoRetryQueued.compareAndSet(false, true)) return
        pgpMigrateWorker.execute {
            try {
                retryClearRedo(ctx)
            } finally {
                clearRedoRetryQueued.set(false)
            }
        }
    }

    /** Routes a history command that found no session, or a locked or unprepared store. [hint] is the wait: SESSION or LOCKED. */
    private fun routeHistoryWait(ctx: Context, type: String, body: JSONObject, hint: HistoryParkRegistry.Wait) {
        when (type) {
            "historyRead" -> handleHistoryRead(ctx, body, hint)
            "historyLoad" -> handleHistoryLoad(ctx, body, hint)
            "historyLoadOlder" -> handleHistoryLoadOlder(ctx, body, hint)
            "historyOpenConversation" -> handleHistoryOpen(ctx, body, hint)
        }
    }

    private fun handleHistoryLoad(ctx: Context, body: JSONObject, hint: HistoryParkRegistry.Wait = HistoryParkRegistry.Wait.SESSION) {
        val reqId = echoId(body)
        val options = body.optJSONObject("options")
        historyCore.start(reqId, HistoryParkRegistry.Kind.LOAD, hint, historyReply(reqId)) { e ->
            historyCore.judged(e, historyVerdict(ctx, "historyLoad")) { w -> historyCore.serveLoad(e, options, w) }
        }
    }

    private fun handleHistoryRead(ctx: Context, body: JSONObject, hint: HistoryParkRegistry.Wait = HistoryParkRegistry.Wait.SESSION) {
        val reqId = echoId(body)
        val options = body.optJSONObject("options")
        if (options == null || !options.has("limit")) {
            // Full result is kept as before. Log the caller label only, never content.
            val n = unboundedHistoryReads.incrementAndGet()
            val caller = options?.optString("caller").orEmpty().ifEmpty { "unknown" }
            Log.i(TAG, "historyRead.unbounded caller=$caller count=$n")
        }
        historyCore.start(reqId, HistoryParkRegistry.Kind.READ, hint, historyReply(reqId)) { e ->
            historyCore.judged(e, historyVerdict(ctx, "historyRead")) { w -> historyCore.serveRead(e, options, w) }
        }
    }

    private fun handleHistoryAppend(body: JSONObject) {
        val reqId = echoId(body)
        val hist = currentSession()?.history
        val entry = body.optJSONObject("entry")
        if (hist == null || entry == null || !hist.isReady()) {
            ack(reqId, false, error = "history_not_ready")
            return
        }
        hist.append(entry) { ok ->
            ack(reqId, ok, result = JSONObject().put("ok", ok), error = if (ok) null else "append_failed")
        }
    }

    // ---- local read store (interface spec v0.2 6.2–6.4) -----------------------------

    private fun viewportOf(o: JSONObject?): LocalViewport? {
        if (o == null) return null
        return try {
            val w = o.getDouble("widthPt")
            val h = o.getDouble("heightPt")
            LocalViewport(
                widthPt = w,
                heightPt = h,
                orientation = o.optString("orientation", if (h >= w) "portrait" else "landscape"),
                fontScale = o.optDouble("fontScale", 1.0),
                layoutVersion = o.optInt("layoutVersion", 1),
            )
        } catch (e: Exception) {
            null
        }
    }

    private fun kindName(kind: LocalMediaKind): String = kind.name.lowercase()

    private fun itemJson(item: PageItem): JSONObject {
        val o = JSONObject()
            .put("stableId", item.stableId)
            .put("sortTs", item.sortTs)
            .put("dir", item.dir)
            .put("sendId", item.sendId ?: JSONObject.NULL)
            // §25.52AC.2: the sendKey, which historyDeleteMessage takes as messageId.
            .put("messageId", item.messageId ?: JSONObject.NULL)
            .put("kind", kindName(item.kind))
            .put("revision", item.revision)
            .put(
                "layout",
                JSONObject().put("wPt", item.layoutW).put("hPt", item.layoutH).put("measured", item.measured),
            )
        item.body?.let { o.put("body", it) }
        if (item.mediaState != null) {
            o.put(
                "media",
                JSONObject()
                    .put("cid", item.mediaCid ?: JSONObject.NULL)
                    .put("mime", item.mediaMime ?: JSONObject.NULL)
                    .put("widthPx", item.widthPx ?: JSONObject.NULL)
                    .put("heightPx", item.heightPx ?: JSONObject.NULL)
                    .put("state", item.mediaState),
            )
        }
        return o
    }

    private fun pageJson(page: LocalPage): JSONObject {
        val items = JSONArray()
        for (item in page.items) items.put(itemJson(item))
        return JSONObject()
            .put("items", items)
            .put("olderCursor", page.olderCursor ?: JSONObject.NULL)
            .put("olderState", page.olderState)
            .put("scanExhausted", page.scanExhausted)
            .put("generation", page.generation)
            .put("syncState", page.syncState)
            .put(
                "source",
                when (page.source) {
                    LocalSource.LOCAL -> "local"
                    LocalSource.MIGRATING -> "migrating"
                    LocalSource.LOCKED -> "locked"
                },
            )
            .put("short", page.short)
            .put("capped", page.capped)
            .put("error", page.error ?: JSONObject.NULL)
    }

    /** Events for the page: `event:historyChange` with `payload.kind` (inserted, updated, deleted, cleared). */
    private fun localEventJson(ev: LocalChatEvent): JSONObject {
        val p = JSONObject()
        when (ev) {
            is LocalChatEvent.Inserted -> {
                val items = JSONArray()
                for (item in ev.items) items.put(itemJson(item))
                p.put("kind", "inserted").put("convKey", ev.convKey).put("position", ev.position).put("items", items)
            }
            is LocalChatEvent.Updated -> p.put("kind", "updated").put("convKey", ev.convKey)
                .put("stableId", ev.stableId).put("revision", ev.revision)
            is LocalChatEvent.Deleted -> p.put("kind", "deleted").put("convKey", ev.convKey).put("stableId", ev.stableId)
            is LocalChatEvent.OlderAvailable -> p.put("kind", "olderAvailable").put("convKey", ev.convKey)
            LocalChatEvent.Locked -> p.put("kind", "locked")
            is LocalChatEvent.Cleared -> p.put("kind", "cleared").put("scope", ev.scope)
                .put("convKey", ev.convKey ?: JSONObject.NULL).put("pendingKept", ev.pendingKept)
        }
        return JSONObject().put("type", "event:historyChange").put("payload", p)
    }

    /** The gate (G0 `no_key`, G1 `not_ready`) and then the answer of [NativeHistoryDelete]: one ack per request, sent through the event channel. */
    private fun historyDeleteCommand(context: Context, type: String, body: JSONObject) {
        // 25.52Y.75: the snapshot. An unknown state is not_ready, and nothing is deleted or read from the payload.
        val snap = NativeWallet.vault(context).snapshotState()
        if (snap == null) scheduleSnapshotRefresh(context)
        val gate = NoKeyGate.gateOf(snap ?: return emitEvent(NativeHistoryDelete.ack(type, body, NoKeyGate.NOT_READY, currentSession()?.history?.localStore())), NativeSessionState.isReady(), keyOnly = NativeWallet.vault(context).snapshotKeyOnly())
        val answer = NoKeyGate.answerFor(type, gate)
        val refusal = if (answer == NoKeyGate.NO_KEY || answer == NoKeyGate.NOT_READY) answer else null
        emitEvent(NativeHistoryDelete.ack(type, body, refusal, currentSession()?.history?.localStore()))
    }

    private fun handleHistoryOpen(ctx: Context, body: JSONObject, hint: HistoryParkRegistry.Wait = HistoryParkRegistry.Wait.SESSION) {
        val reqId = echoId(body)
        val convKey = body.optString("convKey", "").lowercase()
        val vp = viewportOf(body.optJSONObject("viewport"))
        if (convKey.isEmpty() || vp == null) {
            ack(reqId, false, error = HistoryWaitCore.BAD_REQUEST)
            return
        }
        historyCore.start(reqId, HistoryParkRegistry.Kind.PAGE, hint, historyReply(reqId)) { e ->
            historyCore.judged(e, historyVerdict(ctx, "historyOpenConversation")) { w ->
                historyCore.servePage(e, w) { store -> store.openPage(convKey, vp) }
            }
        }
    }

    private fun handleHistoryLoadOlder(ctx: Context, body: JSONObject, hint: HistoryParkRegistry.Wait = HistoryParkRegistry.Wait.SESSION) {
        val reqId = echoId(body)
        val convKey = body.optString("convKey", "").lowercase()
        val cursor = body.optString("cursor", "")
        val vp = viewportOf(body.optJSONObject("viewport"))
        if (convKey.isEmpty() || cursor.isEmpty() || vp == null) {
            ack(reqId, false, error = HistoryWaitCore.BAD_REQUEST)
            return
        }
        historyCore.start(reqId, HistoryParkRegistry.Kind.PAGE, hint, historyReply(reqId)) { e ->
            historyCore.judged(e, historyVerdict(ctx, "historyLoadOlder")) { w ->
                historyCore.servePage(e, w) { store -> store.olderPage(convKey, cursor, vp) }
            }
        }
    }

    private fun handleHistoryReportLayout(body: JSONObject) {
        val reqId = echoId(body)
        val hist = currentSession()?.history
        val store = hist?.localStore()
        val convKey = body.optString("convKey", "").lowercase()
        val stableId = body.optString("stableId", "")
        val vp = viewportOf(body.optJSONObject("viewport"))
        val wPt = body.optDouble("wPt", Double.NaN)
        val hPt = body.optDouble("hPt", Double.NaN)
        if (store == null || convKey.isEmpty() || stableId.isEmpty() || vp == null || wPt.isNaN() || hPt.isNaN() || hPt <= 0) {
            ack(reqId, false, error = "bad_request")
            return
        }
        val written = store.reportLayout(convKey, stableId, vp, wPt, hPt)
        ack(reqId, true, result = JSONObject().put("written", written))
    }

    private fun handleHistoryClearCache(body: JSONObject) {
        val reqId = echoId(body)
        val hist = currentSession()?.history
        val store = hist?.localStore()
        if (store == null) {
            ack(reqId, false, error = "not_ready")
            return
        }
        val pendingKept = when (body.optString("scope", "")) {
            "conversation" -> {
                val convKey = body.optString("convKey", "").lowercase()
                if (convKey.isEmpty()) {
                    ack(reqId, false, error = "bad_request")
                    return
                }
                store.clearConversation(convKey)
            }
            "account" -> store.clearAccount()
            else -> {
                ack(reqId, false, error = "bad_request")
                return
            }
        }
        ack(reqId, true, result = JSONObject().put("pendingKept", pendingKept))
    }

    private fun handleHistoryFullSync(body: JSONObject) {
        val reqId = echoId(body)
        val hist = currentSession()?.history
        if (hist == null || !hist.isReady()) {
            ack(reqId, false, error = "not_ready")
            return
        }
        hist.startFullSync { ok -> ack(reqId, ok, result = JSONObject().put("ok", ok), error = if (ok) null else "sync_failed") }
    }

    /** Migration import (spec r2 11.2): at most 200 rows per call. Sendkeys, stable ids, dedupe and sealing are native. */
    private fun handleHistoryImportBatch(body: JSONObject) {
        val reqId = echoId(body)
        val hist = currentSession()?.history
        val store = hist?.localStore()
        if (store == null) {
            ack(reqId, false, error = "not_ready")
            return
        }
        if (body.optString("accountKey", "") != store.accountKey) {
            ack(reqId, false, error = "account_mismatch")
            return
        }
        val arr = body.optJSONArray("rows")
        if (arr == null) {
            ack(reqId, false, error = "bad_request")
            return
        }
        if (arr.length() > 200) {
            ack(reqId, false, error = "batch_too_large")
            return
        }
        val rows = ArrayList<network.conet.chat.localread.ImportRow>(arr.length())
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i)
            val conv = o?.optString("convKey", "")?.lowercase().orEmpty()
            val dir = o?.optString("dir", "").orEmpty()
            if (o == null || conv.isEmpty() || (dir != "in" && dir != "out") || !o.has("ts") || !o.has("body")) {
                ack(reqId, false, error = "bad_request")
                return
            }
            rows.add(
                network.conet.chat.localread.ImportRow(
                    convKey = conv,
                    sendId = o.optString("sendId", "").ifEmpty { null },
                    dir = dir,
                    ts = o.optLong("ts"),
                    body = o.optString("body"),
                    pendingPublish = o.optBoolean("pendingPublish", false),
                    cid = o.optString("cid", "").ifEmpty { null },
                ),
            )
        }
        val r = store.importRows(rows)
        ack(
            reqId,
            true,
            result = JSONObject()
                .put("inserted", r.inserted)
                .put("existing", r.existing)
                .put("collapsed", r.collapsed)
                .put("rejected", r.rejected),
        )
    }

    /** Row count and the M3 digest of the held rows, for the PWA to compare (spec r2 11.1 M3, 11.2). */
    private fun handleHistoryVerifyImport(body: JSONObject) {
        val reqId = echoId(body)
        val store = currentSession()?.history?.localStore()
        if (store == null) {
            ack(reqId, false, error = "not_ready")
            return
        }
        if (body.optString("accountKey", "") != store.accountKey) {
            ack(reqId, false, error = "account_mismatch")
            return
        }
        val v = store.verifyDigest()
        ack(reqId, true, result = JSONObject().put("rows", v.rows).put("digest", v.digest))
    }

    // ---- mailbox commands / voice ----------------------------------------------------

    private fun handleVoiceEphemeral(body: JSONObject, prepare: Boolean) {
        val owner = currentSession()?.eoa?.takeIf { it.isNotBlank() } ?: NativeSessionState.readyEoa()
        val readyOwner = owner?.takeIf { NativeSessionState.readyEoa() == it }
        val result = network.conet.chat.nativekey.VoiceEphemeralBridge.execute(body, readyOwner, prepare)
        if (result.optBoolean("ok")) ack(echoId(body), true,
            result = network.conet.chat.nativekey.VoiceEphemeralBridge.ackResult(result, prepare))
        else ack(echoId(body), false, error = result.optString("error", "bad_request"))
    }

    private fun handleMailboxCommand(body: JSONObject) {
        val reqId = echoId(body)
        // Refuse before the session or router checks; invalid voice requests never reach a network path.
        val command = body.optJSONObject("command")
        if (command != null && !VoiceV4MailboxGuard.isAllowed(command)) {
            ack(reqId, false, error = "not_supported")
            return
        }
        val s = currentSession()
        if (s == null) {
            ack(reqId, false, error = "not_ready")
            return
        }
        val routeKey = body.optString("routerArmoredPublicKey", "")
        if (command == null || !routeKey.contains("BEGIN PGP PUBLIC KEY")) {
            ack(reqId, false, error = "bad_mailbox_command")
            return
        }
        postSignedMailboxCommand(s, routeKey, command) { ok, _ ->
            ack(reqId, true, result = JSONObject().put("ok", ok))
        }
    }

    private fun handleVoiceListen(body: JSONObject) {
        val reqId = echoId(body)
        val sessionId = body.optString("sessionId", "")
        synchronized(lock) { voiceSessions.add(sessionId) }
        // The shell's native voice signaling owns the voice SSE — never open a second one.
        ack(reqId, true, result = JSONObject().put("ok", true).put("delegated", true).put("sessionId", sessionId))
    }

    private fun handleVoiceUnlisten(body: JSONObject) {
        val reqId = echoId(body)
        synchronized(lock) { voiceSessions.remove(body.optString("sessionId", "")) }
        ack(reqId, true, result = JSONObject().put("ok", true))
    }

    private fun handleVoiceFrame(body: JSONObject) {
        // V1 frames expose metadata outside CVC2 and cannot be used after the V4 hard switch.
        ack(echoId(body), false, error = "not_supported")
    }

    // ---- listen lifecycle -------------------------------------------------------------

    private fun startListen(ctx: Context, s: Session) {
        if (!sessionOwnsWallet(s)) return
        // A pending session starts only through armIfReady, which clears the mark before it calls here (r2 R2-1 fallback).
        if (s.noPagePending) return
        ensureNetworkWatch(ctx)
        listen.start(ctx, s, onStatus = listenStatus(s), onInbound = { p, h, v, a -> handleInbound(s, p, h, v, a) })
        main.post {
            // Started while the app is in the background (page reload, call push):
            // it pauses again unless a call needs it.
            if (lifecycleKnown && !appInForeground) {
                pauseOwed = true
                postIdleCheck()
            }
        }
        checkOwnRoute(ctx, s, "listen start")
    }

    // ---- own route vs chain (see BeamioOwnRouteCheck) --------------------------------------

    private val routeCheckGen = java.util.concurrent.atomic.AtomicInteger(0)
    private val routeCheckSignal = Object()

    /** Network back: a check waiting to retry reads the chain now. */
    private fun kickOwnRouteCheck() {
        synchronized(routeCheckSignal) { routeCheckSignal.notifyAll() }
    }

    /**
     * Check the session's route against the chain record. A failed read retries
     * with backoff and never changes the route; a different chain route wins and
     * the listen reopens on it. One check runs at a time; a newer one ends it.
     */
    private fun checkOwnRoute(ctx: Context, s: Session, reason: String) {
        if (!sessionOwnsWallet(s)) return
        val gen = routeCheckGen.incrementAndGet()
        kickOwnRouteCheck()
        Thread({
            val walletGeneration = s.walletGeneration
            val alive = { routeCheckGen.get() == gen && currentSession() === s && !s.destroyed &&
                s.walletGeneration == walletGeneration && sessionOwnsWallet(s) }
            // Page handoff: a running listen on another route than the session's reopens now.
            val inUse = s.listenRouteKeyId
            val wanted = BeamioOwnRouteCheck.routeKeyId(s.ownRouteArmoredPublicKey)
            if (inUse.isNotEmpty() && wanted.isNotEmpty() && inUse != wanted) {
                Log.w(TAG, "own route: listen on $inUse, session route $wanted ($reason); reopening")
                main.post { if (alive() && listen.isRunning()) reopenListen(ctx, s) }
            }
            val verdict = BeamioOwnRouteCheck.reconcile(
                listenArmor = { s.ownRouteArmoredPublicKey },
                read = {
                    if (alive()) BeamioOwnRouteCheck.readChainRoute(s.conetRpcUrl, s.eoa)
                    else BeamioOwnRouteCheck.ChainRoute.Error("stale_owner")
                },
                sleep = { ms ->
                    synchronized(routeCheckSignal) {
                        try {
                            routeCheckSignal.wait(ms)
                        } catch (_: InterruptedException) {
                        }
                    }
                    alive()
                },
                onRetry = { why, ms ->
                    Log.w(TAG, "own route check: chain read failed ($why); keeping route=$wanted; retry in ${ms / 1000}s")
                },
            )
            if (!alive()) return@Thread
            when (verdict) {
                is BeamioOwnRouteCheck.Verdict.Match ->
                    Log.i(TAG, "own route check: route=$wanted matches chain ($reason)")
                is BeamioOwnRouteCheck.Verdict.NoRoute ->
                    Log.w(TAG, "own route check: chain has no route; keeping route=$wanted")
                is BeamioOwnRouteCheck.Verdict.Switch -> {
                    Log.w(TAG, "own route mismatch: route=$wanted chain=${verdict.routeKeyId} ($reason); reconnecting on the chain route")
                    main.post { if (alive()) applyChainRoute(ctx, s, verdict) }
                }
                is BeamioOwnRouteCheck.Verdict.Retry -> Unit
            }
        }, "conet-chat-route-check").apply { isDaemon = true }.start()
    }

    /** Main thread. The chain route replaces the session's and the stored one. */
    private fun applyChainRoute(ctx: Context, s: Session, v: BeamioOwnRouteCheck.Verdict.Switch) {
        if (!sessionOwnsWallet(s)) return
        s.ownRouteArmoredPublicKey = v.routeArmor
        val mailboxIp = s.nodes.firstOrNull { it.domain.equals(v.routeKeyId, ignoreCase = true) }?.ip.orEmpty()
        s.mailboxIp = mailboxIp
        try {
            BeamioChatPgpStore.upsertFromWeb(
                ctx,
                JSONObject()
                    .put("eoa", s.eoa)
                    .put("routePublicKeyArmor", v.routeArmor),
            )
            val roster = BeamioChatPgpStore.loadSiNodes(ctx)
            if (mailboxIp.isNotEmpty() && roster.isNotEmpty()) {
                BeamioChatPgpStore.storeChainRoster(ctx, roster, mailboxIp)
            }
        } catch (e: Exception) {
            Log.w(TAG, "persist chain route: ${e.message}")
        }
        emitEvent(
            JSONObject().put("type", "event:log").put("level", "warn")
                .put("message", "own route switched to the chain route ${v.routeKeyId}"),
        )
        // A paused listen picks the new route up when it resumes.
        if (listen.isRunning()) reopenListen(ctx, s)
    }

    private fun reopenListen(ctx: Context, s: Session) {
        if (!sessionOwnsWallet(s)) return
        listen.start(ctx, s, onStatus = listenStatus(s), onInbound = { p, h, v, a -> handleInbound(s, p, h, v, a) })
    }

    /**
     * Back in the foreground with no word from the mailbox for this long: reopen
     * the listen. A stream that died while the process was frozen is not always
     * reported, and only a new listen makes the mailbox send what it holds.
     */
    private const val RESUME_STALE_MS = 45_000L

    private fun resumeListen() {
        val ctx = appContext ?: return
        val s = currentSession() ?: return
        if (!sessionOwnsWallet(s)) return
        // A pending session is armed, not resumed (r2 B1): the page's resume and the finish of init both reach this function.
        if (s.noPagePending) {
            armIfReady(ctx, s)
            return
        }
        if (listen.isRunning()) {
            // Connected (or reconnecting by itself) and recently heard: keep it.
            val quietMs = listen.msSinceLastMailboxFrame()
            if (quietMs < RESUME_STALE_MS) return
            Log.i(TAG, "resume: mailbox quiet ${quietMs / 1000}s; reopening the listen")
        }
        listen.resume(ctx, s, onStatus = listenStatus(s), onInbound = { p, h, v, a -> handleInbound(s, p, h, v, a) })
    }

    /**
     * Open a new mailbox listen now (new instance, new stream key) in place of a
     * connected one. The mailbox sends every message not yet ACKed on each new
     * listen, so a message that missed this listen (stored while it was being set
     * up, or written to a dead earlier listen of this device) arrives now instead
     * of at the next reconnect. Messages already handled are deduplicated.
     * The app calls it while a call rings, so the caller's cancel is not held back.
     * Returns false when no listen is connected (one that is connecting gets the
     * stored messages anyway).
     */
    fun refreshListen(reason: String): Boolean {
        val ctx = appContext ?: return false
        val s = currentSession() ?: return false
        if (!listen.isRunning() || !listenConnected) return false
        Log.i(TAG, "listen refreshed for $reason")
        startListen(ctx, s)
        return true
    }

    private fun destroy() {
        // Page destroy is a UI lock (ui_lock, supplement 2026-11-20). It does not lock or clear the native session: the native unlock persists until a
        // cold start, and the native record is kept. The VoiceChannelKeys temporary keys and the incoming-call listen are NOT stopped or cleared here
        // (a locked account still receives and recognises a call). They end at identity clear (finishClearIdentity), and
        // the temporary keys also at an account change (the pointer's unique exit). The account-change listen stop is not yet wired (no module hook).
        // A1 (rule 2026-11-20): the UI lock clears nothing held natively or by the session. The page session, its history keys and voiceSessions stay;
        // a page that reloads reattaches to the running session. The SDK keeps no UI reading: the UI owns the lock.
        BeamioConetChatSignBroker.cancelAll("destroyed")
        // UI-only notices. The event name of the UI lock is pending the PWA reply; `ui_lock` is the provisional name.
        val hadHistory = synchronized(lock) { session?.history != null }
        // Kept only where there is no history store, as before; a store keeps its own state and is not locked by the UI lock.
        if (!hadHistory) emitEvent(JSONObject().put("type", "event:historyChange").put("payload", JSONObject().put("kind", "locked")))
        emitEvent(JSONObject().put("type", "event:uiLock").put("payload", JSONObject().put("reason", "ui_lock")))
        emitEvent(JSONObject().put("type", "event:status").put("payload", statusPayload("destroyed", null)))
    }

    /**
     * The end of the page session, for identity clear only (A1, rule 2026-11-20): the session is marked destroyed, its history keys are wiped and
     * dropped, and voiceSessions are cleared. A UI lock never calls this.
     */
    private fun endPageSession() {
        network.conet.chat.nativekey.VoiceEphemeral.clearAll()
        VoiceV4CallStage.clear()
        synchronized(lock) {
            session?.destroyed = true
            session?.clearReceiptState()
            session?.history?.destroy()
            session?.history = null
            session = null
            voiceSessions.clear()
        }
        historyCore.onTeardown()
    }

    /** Last listen status was `listening` (connected). */
    @Volatile
    private var listenConnected = false

    /** K8: the status callback of a mailbox listen. A handshake retries this session's unconfirmed stored copies at once (listen thread). */
    private fun listenStatus(s: Session): (String, String?) -> Unit = { st, d ->
        emitStatus(st, d)
        if (st == "listening" && d == "handshake") s.storedAck.retryNow()
    }

    private fun emitStatus(status: String, detail: String?) {
        listenConnected = status == "listening"
        emitEvent(JSONObject().put("type", "event:status").put("payload", statusPayload(status, detail)))
    }

    // ---- inbound + dual receipts -------------------------------------------------------

    private fun handleInbound(origin: Session, plaintext: String, armorHash: String, viaDomain: String, armor: String, replay: Boolean = false) {
        val ctx = appContext ?: return
        // N61 ⑥: a frame is handled only while the session that started its listen is still the current, live session of its wallet.
        if (!network.conet.chat.nativekey.InboundOriginGate.admits(origin, currentSession(), origin.destroyed, sessionOwnsWallet(origin))) return
        val s = origin
        // The sender fans one message out to several entries; the mailbox then forwards each
        // copy. Identical armor (same keccak) is one message: no second event, no second receipt.
        if (armorHash.isNotEmpty() && !markSeen(armorHash)) {
            // Redelivered before the app confirmed it (page reloaded or was
            // suspended): hand it over again. The app deduplicates by sendId.
            val pending = s.pendingAcks[armorHash]
            if (pending != null) {
                emitInboundMessage(pending.plaintext, pending.from, armorHash, pending.viaDomain, pending.silentBusy)
                // K2 (iOS acceptVerifiedInbound, known branch): a copy the local inbox already holds is confirmed to the mailbox again.
                // StoredAckRetry keeps one confirmation in flight or armed per armorHash, so a repeat here sends nothing extra.
                if (s.deferAck) s.storedAck.confirm(armorHash)
            }
            return
        }
        verifyEnvelope(ctx, plaintext) { from ->
            if (from.isNullOrEmpty()) {
                emitEvent(
                    JSONObject().put("type", "event:log").put("level", "warn")
                        .put("message", "inbound verify failed — drop"),
                )
                // N61 ⑦: a refused frame may be judged again on its redelivery.
                seenArmor.forget(armorHash)
                return@verifyEnvelope
            }
            // Unknown voice* types: drop before classify (iOS BeamioVoiceMailboxGuard).
            // voice_message_v1 is kept; the six call-signal types keep existing admit gates.
            if (BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(plaintext)) {
                emitEvent(
                    JSONObject().put("type", "event:log").put("level", "info")
                        .put("message", "inbound unknown voice* type — drop"),
                )
                seenArmor.forget(armorHash)
                return@verifyEnvelope
            }
            // Ordinary chat message with a sendId: one delivery, one notification and one stored row per (recipient, verified sender, sendId),
            // whatever armor the copy carries. Two-phase: a committed copy is a duplicate (acked to the mailbox, not handed to the page); a copy
            // of the same key already in flight is left alone (no delivery, no ack) so the mailbox redelivers it later. The record is committed
            // only when this copy is stored or delivered and acked, and aborted if it fails before that. A replay of a stored inbox entry was
            // admitted when it first arrived, so it is handed over again and never judged here.
            val dedupeSendId = if (replay) null else (SenderReceipt.classify(plaintext) as? SenderReceipt.Verdict.Ordinary)?.sendId
            var sendIdInFlight = false
            if (dedupeSendId != null) {
                when (InboundSendIdDedupeStore.begin(ctx, s.eoa, from, dedupeSendId)) {
                    InboundSendIdDedupe.Admit.DUPLICATE -> {
                        Log.i(TAG, "inbound duplicate sendId - not delivered again")
                        // K8: the one confirmation of a duplicate goes through the stored-ack retry (no own send, no lost failure).
                        if (armorHash.isNotEmpty() && s.ownRouteArmoredPublicKey.contains("BEGIN PGP PUBLIC KEY")) {
                            s.storedAck.confirm(armorHash)
                        }
                        return@verifyEnvelope
                    }
                    InboundSendIdDedupe.Admit.IN_FLIGHT -> {
                        Log.i(TAG, "inbound sendId in flight - left for redelivery")
                        return@verifyEnvelope
                    }
                    InboundSendIdDedupe.Admit.START -> sendIdInFlight = true
                }
            }
            // Call control: one signal per frame, from the signed text (InboundCallControl). An admission refusal drops the whole frame.
            // The page-facing tail of the frame: the deferred ack or the emit with its receipts.
            // Ends this copy's in-flight mark when it leaves without delivery. Idempotent; a no-op unless the copy was started.
            fun abortSendIdInFlight() {
                if (sendIdInFlight && dedupeSendId != null) {
                    sendIdInFlight = false
                    InboundSendIdDedupeStore.abort(ctx, s.eoa, from, dedupeSendId)
                }
            }
            fun deliverFrame(silentBusy: Boolean = false) {
                try {
                    if (s.deferAck && armorHash.isNotEmpty()) {
                        // S1 (iOS 134): the copy is stored first. Only a stored copy is confirmed to the mailbox and handed to the page;
                        // a copy that could not be stored is neither confirmed nor committed, so the mailbox redelivers it.
                        val stored = armor.isNotEmpty() && BeamioConetChatInboxStore.put(ctx, armorHash, armor, viaDomain)
                        if (!stored) {
                            Log.w(TAG, "inbound not stored - not confirmed")
                            abortSendIdInFlight()
                            seenArmor.forget(armorHash)
                            return
                        }
                        s.pendingAcks[armorHash] = PendingAck(plaintext, from, viaDomain, System.currentTimeMillis(), silentBusy)
                        s.storedAck.confirm(armorHash)
                        emitInboundMessage(plaintext, from, armorHash, viaDomain, silentBusy)
                    } else {
                        emitInboundMessage(plaintext, from, armorHash, viaDomain, silentBusy)
                        emitDualReceipts(ctx, s, plaintext, armorHash, from)
                    }
                } catch (e: Throwable) {
                    abortSendIdInFlight()
                    throw e
                }
                // Commit point: stored in the inbox (deferred ack) or delivered and acked. Only now is the sendId record written.
                if (sendIdInFlight && dedupeSendId != null) {
                    sendIdInFlight = false
                    InboundSendIdDedupeStore.commit(ctx, s.eoa, from, dedupeSendId)
                }
            }
            when (val d = InboundCallControl.decide(plaintext, from, armorHash, controlReplays, s.eoa, System.currentTimeMillis())) {
                is InboundCallControl.Outcome.Refused -> {
                    // An authentic signal past its signed expiry is confirmed to the mailbox, which would redeliver it for ever. Nothing else changes.
                    val now = System.currentTimeMillis()
                    if (InboundCallControl.confirmsExpired(plaintext, from, armorHash, replay, s.ownRouteArmoredPublicKey, s.eoa, now)) {
                        s.storedAck.confirm(armorHash)
                    }
                    abortSendIdInFlight(); seenArmor.forget(armorHash); return@verifyEnvelope
                }
                is InboundCallControl.Outcome.Deliver -> if (d.type == "voice_call_offer_v1") {
                    // The caller key judgement follows the admitted offer. Until its verdict the frame is neither delivered nor receipted.
                    // A verdict that does not pass ends the call inside the flow (and the shell is told); nothing reaches the page.
                    val now = System.currentTimeMillis()
                    // The admitted offer's own createdAt: the note time of its history entry (the same frame decide admitted).
                    val signalJson = CallControlGate.signedSignal(plaintext)?.signalJson
                    val offerCreatedAt = network.conet.chat.nativekey.CallKeyNotes.offerCreatedAt(signalJson)
                    val epoch = network.conet.chat.nativekey.CallKeyStore.epochOf(s.eoa)
                    // A call of this device in progress comes first (contract G1, H1, I1). A silenced offer is never judged: it writes the busy
                    // note and reaches the page marked silentBusy. Otherwise the judgement runs as before.
                    network.conet.chat.nativekey.NativeBusyGate.routeOffer(
                        s.eoa, d.callId, d.sessionId,
                        silent = {
                            VoiceV4CallStage.markEnded(d.callId, d.sessionId)
                            network.conet.chat.nativekey.CallBusyNote.write(
                                network.conet.chat.nativekey.CallKeyNotes.storeOf(ctx), s.eoa, d.callId, d.sessionId, d.from,
                                offerCreatedAt, now, epoch,
                            ) { keyNoteSinkFor(s.eoa) }
                            deliverFrame(silentBusy = true)
                        },
                        judge = {
                            offerCreatedAt?.let {
                                network.conet.chat.nativekey.CallKeyNotes.offerSeen(ctx, s.eoa, d.callId, d.sessionId, it, now, epoch) { keyNoteSinkFor(s.eoa) }
                            }
                            network.conet.chat.nativekey.CallKeyJudgeFlow.shared.request(
                                s.eoa, d.callId, d.sessionId, d.from,
                                network.conet.chat.nativekey.CallKeyJudgeFlow.keepUntil(
                                    offerCreatedAt, network.conet.chat.nativekey.CallKeyNotes.offerExpiresAt(signalJson), now,
                                ),
                                now,
                                network.conet.chat.nativekey.CallKeyJudgeFlow.incomingWork(ctx, d.from, s.eoa, epoch),
                                // The envelope signature, signer = envelope from = offer from, and offer to = this account were checked by
                                // verifyEnvelope and InboundCallControl before this point, so this entry brings its own pin check (ruling A1).
                                offlinePin = network.conet.chat.nativekey.CallKeyJudgeFlow.offlinePin(ctx, d.from, s.eoa),
                                onFirst = { v ->
                                    network.conet.chat.nativekey.CallKeyNotes.onFirstVerdict(ctx, s.eoa, d.callId, d.sessionId, d.from, offerCreatedAt, epoch, v, now) {
                                        keyNoteSinkFor(s.eoa)
                                    }
                                },
                            ) { verdict ->
                                if (!verdict.passed) {
                                    abortSendIdInFlight()
                                    return@request
                                }
                                // After busy + key: infrastructure relay check (A1-1). Wire already retained the offer.
                                val offerObj = runCatching {
                                    signalJson?.let { JSONObject(it) }
                                }.getOrNull()
                                io.execute {
                                    val relayOk = offerObj != null &&
                                        VoiceV4Wire.offerRelayKeyCheckPasses(offerObj, s.eoa)
                                    main.post {
                                        if (currentSession() !== s) {
                                            abortSendIdInFlight()
                                            return@post
                                        }
                                        if (!relayOk) {
                                            VoiceV4CallStage.markEnded(d.callId, d.sessionId)
                                            try {
                                                callKeyVerdictObserver?.invoke(
                                                    d.callId, d.sessionId, d.from,
                                                    VoiceV4Wire.RELAY_KEY_CHECK_FAILED,
                                                )
                                            } catch (e: Exception) {
                                                Log.w(TAG, "relay key announce failed: ${e.message}")
                                            }
                                            // Host seals declined via I-6; page sees silentBusy (no ring).
                                            deliverFrame(silentBusy = true)
                                            return@post
                                        }
                                        try {
                                            callControlObserver?.invoke(d.type, d.callId, d.sessionId, d.from)
                                        } catch (e: Exception) {
                                            Log.w(TAG, "call control observer failed: ${e.message}")
                                        }
                                        deliverFrame()
                                    }
                                }
                            }
                        },
                    )
                    // handed to the async judgement: its own exits abort; a delivery commits or aborts in deliverFrame.
                    return@verifyEnvelope
                } else main.post {
                    try {
                        callControlObserver?.invoke(d.type, d.callId, d.sessionId, d.from)
                    } catch (e: Exception) {
                        Log.w(TAG, "call control observer failed: ${e.message}")
                    }
                }
                is InboundCallControl.Outcome.Ordinary -> Log.i(TAG, "call control not delivered: ${d.reason}")
            }
            deliverFrame()
        }
    }

    private fun emitInboundMessage(plaintext: String, from: String, armorHash: String, viaDomain: String, silentBusy: Boolean = false) {
        emitEvent(JSONObject().put("type", "event:message").put("payload", inboundPayload(plaintext, from, armorHash, viaDomain, silentBusy)))
    }

    /**
     * The `event:message` payload of an inbound message. [silentBusy] marks an offer silenced because this device was busy (contract I1). It is a
     * local flag beside `line`, not part of the signed offer, and it is present only on a silenced offer.
     */
    internal fun inboundPayload(plaintext: String, from: String, armorHash: String, viaDomain: String, silentBusy: Boolean = false): JSONObject {
        val payload = JSONObject()
            .put("line", plaintext)
            .put("from", from)
            .put("armorHash", armorHash)
            .put("viaDomain", viaDomain)
            .put("plain", false)
        if (silentBusy) payload.put("silentBusy", true)
        return payload
    }

    /**
     * The app stored these messages: now send the mailbox ACK (deletes the
     * offline copy) and the sender's delivery receipt.
     */
    private fun handleAckInbound(body: JSONObject) {
        val ctx = appContext ?: return
        val s = currentSession() ?: return
        val hashes = ArrayList<String>()
        body.optJSONArray("armorHashes")?.let { arr ->
            for (i in 0 until arr.length()) arr.optString(i, "").takeIf { it.isNotBlank() }?.let { hashes.add(it) }
        }
        body.optString("armorHash", "").takeIf { it.isNotBlank() }?.let { hashes.add(it) }
        BeamioConetChatInboxStore.remove(ctx, hashes)
        for (hash in hashes) {
            val pending = s.pendingAcks.remove(hash) ?: continue
            // S1: the mailbox ACK went out when the copy was stored. The page's confirmation only sends the sender's receipt.
            s.receipts.onAcked(pending.plaintext, hash, pending.from)
        }
    }

    /**
     * S1: the mailbox ACK for one stored copy (`gossip_delivery_ack`). [done] gets true only for a 2xx answer whose body says ok:true
     * (iOS InboundFrameRule.isConfirmed). Retries are scheduled by [StoredAckRetry], not here.
     */
    private fun postStoredAck(s: Session, armorHash: String, done: (Boolean) -> Unit) {
        if (!s.ownRouteArmoredPublicKey.contains("BEGIN PGP PUBLIC KEY")) {
            done(false)
            return
        }
        postSignedMailboxCommand(
            s, s.ownRouteArmoredPublicKey,
            JSONObject().put("command", "gossip_delivery_ack").put("armorHash", armorHash),
        ) { ok, json -> done(ok && json?.optBoolean("ok", false) == true) }
    }

    private val ackRetryTimer: java.util.concurrent.ScheduledExecutorService by lazy {
        java.util.concurrent.Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "chat-ack-retry").apply { isDaemon = true } }
    }


    /**
     * Recover the EIP-191 signer. A claimed `from` that differs from the signer is passed on for the app to flag:
     * the recovered address is the only trusted sender identity.
     */
    private fun verifyEnvelope(ctx: Context, plaintext: String, completion: (String?) -> Unit) {
        // D116 / J386: only `text` is the signed text; a `message`-only envelope has none and is not verified (SignedEnvelopeText).
        val (text, sig) = SignedEnvelopeText.textAndSignature(plaintext) ?: run {
            completion(null)
            return
        }
        // The recovered signer is the sender. A claimed `from` that differs is
        // not dropped here: the app keeps the message under the signer and shows
        // a warning for the false claim.
        BeamioOpenPgpHost.shared(ctx).verifyMessage(text, sig) { result ->
            completion(result.getOrNull())
        }
    }

    /** Mailbox ACK (delete offline copy) + sender `beamio_chat_delivery_receipt_v1`. */
    private fun emitDualReceipts(ctx: Context, s: Session, plaintext: String, armorHash: String, from: String) {
        if (s.ownRouteArmoredPublicKey.contains("BEGIN PGP PUBLIC KEY")) {
            postSignedMailboxCommand(
                s, s.ownRouteArmoredPublicKey,
                JSONObject().put("command", "gossip_delivery_ack").put("armorHash", armorHash),
            ) { _, _ -> }
        }
        // The sender's receipt (whitelist, queue, throttle, session binding: SenderReceipt.Pipeline). It never runs on this thread.
        s.receipts.onAcked(plaintext, armorHash, from)
    }

    /** Hands one receipt to [handleSend], bound to [s]; [done] frees its slot when the send has ended. */
    private fun receiptSend(s: Session, route: JSONObject, payload: String, done: () -> Unit) {
        handleSend(
            JSONObject()
                .put("reqId", -1)
                .put("to", route)
                .put("payload", payload)
                .put("sendId", UUID.randomUUID().toString())
                .put("beamioNoPush", true),
            bound = s,
            done = done,
        )
    }

    /**
     * `setRoutes`: the page's full route table for the sender receipts. Always answered. The table must carry the page's
     * `eoa`, and it must be the session's account (`signer_mismatch` otherwise: an old page cannot put routes into a new account's session).
     * Memory only; the log has the counts and nothing else.
     */
    private fun handleSetRoutes(body: JSONObject) {
        val reqId = echoId(body)
        val s = currentSession()
        when (val r = SenderReceipt.setRoutes(body, s?.eoa)) {
            is SenderReceipt.SetResult.Err -> {
                Log.i(TAG, "setRoutes result=${r.code}")
                ack(reqId, false, error = r.code)
            }
            is SenderReceipt.SetResult.Ok -> {
                s!!.receipts.setRoutes(r.routes)
                for ((addr, row) in r.routes) {
                    val router = row.optString("routerArmoredPublicKey", "")
                    if (router.isNotEmpty()) VoiceV4Wire.recordPeerRouteArmor(addr, router)
                }
                Log.i(TAG, "setRoutes accepted=${r.accepted} dropped=${r.dropped}")
                ack(reqId, true, result = JSONObject().put("accepted", r.accepted).put("dropped", r.dropped))
            }
        }
    }

    // ---- shared helpers -----------------------------------------------------------------

    /** Sign (via the PWA) + encrypt a mailbox command to [routerArmoredPublicKey], POST via entry ≠ B. */
    private fun postSignedMailboxCommand(
        s: Session,
        routerArmoredPublicKey: String,
        command: JSONObject,
        completion: (ok: Boolean, json: JSONObject?) -> Unit,
    ) {
        val ctx = appContext
        if (ctx == null) {
            completion(false, null)
            return
        }
        val cmd = JSONObject(command.toString())
        val ownerGeneration = s.walletGeneration
        if (!sessionOwnsWallet(s)) { completion(false, null); return }
        if (!cmd.has("walletAddress")) cmd.put("walletAddress", s.eoa)
        if (!cmd.has("timestamp")) cmd.put("timestamp", System.currentTimeMillis() / 1000)
        val message = cmd.toString()
        BeamioConetChatSignBroker.requestEip191(message) { signResult ->
            if (!sessionOwnsWallet(s) || s.walletGeneration != ownerGeneration || currentSession() !== s) {
                completion(false, null)
                return@requestEip191
            }
            val signature = signResult.getOrNull()
            if (signature == null) {
                completion(false, null)
                return@requestEip191
            }
            BeamioOpenPgpHost.shared(ctx).encryptSignedRouteCommand(message, signature, routerArmoredPublicKey) { enc ->
                val armor = enc.getOrNull()
                if (armor == null) {
                    completion(false, null)
                    return@encryptSignedRouteCommand
                }
                io.execute {
                    if (!sessionOwnsWallet(s) || s.walletGeneration != ownerGeneration || currentSession() !== s) {
                        completion(false, null)
                        return@execute
                    }
                    var json: JSONObject? = null
                    val ok = postToEntries(ctx, armor, routerArmoredPublicKey, s) { body ->
                        json = try {
                            JSONObject(body)
                        } catch (_: Exception) {
                            null
                        }
                    }
                    completion(ok, json)
                }
            }
        }
    }

    /**
     * POST via entry ≠ B (blocking). Wraps the armor to each keyed entry's route PGP; an entry whose wrap fails is skipped and never gets the unwrapped armor. Like the
     * TS gossip core (`outerWrap`). [onBody] receives the 2xx response body (mailbox JSON replies).
     */
    private fun postToEntries(
        ctx: Context,
        armor: String,
        mailboxRoute: String,
        s: Session,
        onBody: ((String) -> Unit)? = null,
    ): Boolean {
        val ownerGeneration = s.walletGeneration
        if (!sessionOwnsWallet(s)) return false
        val exclude = HashSet<String>()
        BeamioSiCipherPost.normalizeIp(s.mailboxIp)?.let { exclude.add(it) }
        if (mailboxRoute.contains("BEGIN PGP")) {
            for (n in s.nodes) {
                if (n.armoredPublicKey.isNotEmpty() &&
                    BeamioConetChatListenSession.fingerprintsOverlap(mailboxRoute, n.armoredPublicKey)
                ) {
                    BeamioSiCipherPost.normalizeIp(n.ip)?.let { exclude.add(it) }
                }
            }
        }
        val host = BeamioOpenPgpHost.shared(ctx)
        // Only keyed entries. Nodes without a PGP key are skipped, and there is no roster fallback that posts
        // unwrapped armor (the bare roster POST is removed).
        val candidates = BeamioChatPgpStore.keyedEntries(s.nodes.map { it.asStoreNode() }, exclude).values.shuffled()

        // One entry at a time; the next only after a clear failure (connection
        // error or reset, non-2xx, `ok:false`, or no answer in 8 s). A timed-out
        // POST may have arrived: the mailbox keeps one copy per ciphertext and
        // the recipient dedupes by sendId. At most 4 entries, about 25 s.
        val started = System.currentTimeMillis()
        for (entry in candidates.take(4)) {
            if (!sessionOwnsWallet(s) || s.walletGeneration != ownerGeneration) return false
            if (System.currentTimeMillis() - started > 25_000L) break
            var wrapped: String? = null
            val latch = CountDownLatch(1)
            host.wrapArmorToEntryRoute(armor, entry.armoredPublicKey) { r ->
                wrapped = r.getOrNull()
                latch.countDown()
            }
            latch.await(8, TimeUnit.SECONDS)
            val postArmor = wrapped
            if (postArmor == null) {
                Log.w(TAG, "post_to_entries: wrap failed or timed out for entry=${entry.ip}; entry skipped")
                continue
            }
            if (!sessionOwnsWallet(s) || s.walletGeneration != ownerGeneration) return false
            val result = BeamioSiCipherPost.post(
                postArmor, listOf(entry), exclude, maxAttempts = 1, timeoutMs = 8_000L,
            )
            if (result.ok) {
                onBody?.invoke(result.body)
                return true
            }
        }
        return false
    }

    /** `true` the first time [armorHash] is seen (bounded, last 512). */

    private fun markSeen(armorHash: String): Boolean = seenArmor.markSeen(armorHash)

    // ---- protocol item 4: no-page history prewarm ----------------------------------------

    /**
     * Protocol item 4: starts the history prewarm of [s] when [HistoryWarm.decide] allows it. The decision and the state change happen under the
     * module lock (M4). The pass runs on the prewarm store's own queue; nothing in it changes a return value, an ack or the listen.
     */
    private fun kickWarm(ctx: Context, s: Session) {
        val now = System.currentTimeMillis()
        val warm: BeamioConetChatHistoryStore = synchronized(lock) {
            if (session !== s) return
            val decision = HistoryWarm.decide(
                warmAllowed = s.warmAllowed,
                hasPageHistory = s.history != null,
                destroyed = s.destroyed,
                signerReady = s.signerReady,
                state = s.warmState,
                attempts = s.warmAttempts,
                lastAttemptMs = s.warmLastAttemptMs,
                nowMs = now,
            )
            if (decision != HistoryWarm.Decision.START || !warmOwns(s)) return
            s.warmAttempts += 1
            s.warmLastAttemptMs = now
            s.warmState = HistoryWarm.State.RUNNING
            // F-2: a retry destroys the previous prewarm store before the new one is built: one local file, one handle, and cancelWarm ends it.
            HistoryWarm.replaceStore(
                s.warmHistory,
                onFailed = { s.warmState = HistoryWarm.State.FAILED; s.warmHistory = null },
            ) { buildWarmStore(ctx, s) }.also { s.warmHistory = it }
        }
        Log.i(TAG, "[history] warm start attempt=${s.warmAttempts}")
        warm.prepare { main.post { drainParkedHistory() } }
        warm.warmSync(HistoryWarm.BUDGET_MS) { result -> onWarmDone(s, warm, result) }
    }

    /**
     * Protocol item 4 (S-2): every call site of [kickWarm] goes through this. A failure of the prewarm start is logged by class name only and
     * never reaches the caller, so the return value of startFromStore and the foreground post are unaffected.
     */
    private fun kickWarmGuarded(ctx: Context, s: Session) {
        try {
            kickWarm(ctx, s)
        } catch (e: Exception) {
            Log.w(TAG, "[history] warm start skipped: ${e.javaClass.simpleName}")
        }
    }

    /** Queue thread of the prewarm store, after its pass. The state changes only while this store is still the session's (M4). */
    private fun onWarmDone(s: Session, warm: BeamioConetChatHistoryStore, result: BeamioConetChatHistoryStore.WarmResult) {
        val current = synchronized(lock) {
            if (s.warmHistory !== warm) {
                false
            } else {
                s.warmState = HistoryWarm.afterResult(result)
                true
            }
        }
        Log.i(TAG, "[history] warm result=${result.name.lowercase()}${if (current) "" else " superseded"}")
        main.post { drainParkedHistory() }
    }

    /** Lock-free: the session is live and still owns its wallet. Used inside the store's key lock, where no module lock may be taken. */
    private fun warmOwns(s: Session): Boolean = !s.destroyed && sessionOwnsWallet(s)

    /** Protocol item 4 (M5): the local-DB root of [s]'s account, derived only from that account's own key and only while the session owns it. */
    private fun warmRoot(s: Session): ByteArray? {
        if (!warmOwns(s)) return null
        val root = BeamioConetChatSignBroker.deriveLocalRootForAccount(s.eoa, "default") ?: return null
        if (!warmOwns(s)) {
            root.fill(0)
            return null
        }
        return root
    }

    /**
     * Protocol item 4 (M2, M5): the prewarm store of [s]. Its log goes to logcat only (never event:log to the page), it has no event sink, and
     * its signature and local-DB root are taken only for [s]'s own account, while the session still owns the wallet.
     */
    private fun buildWarmStore(ctx: Context, s: Session): BeamioConetChatHistoryStore =
        // F-1: built only by HistoryWarm.newStore, which sets autoFlush = false (no write timer, no head poll after the pass).
        HistoryWarm.newStore(
            eoa = s.eoa,
            chainId = s.chainId,
            conetRpcUrl = s.conetRpcUrl,
            ipfsBaseUrl = s.ipfsBaseUrl,
            ipfsWriteBaseUrl = s.ipfsWriteBaseUrl.ifBlank { null },
            apiBaseUrl = s.apiBaseUrl,
            registryAddress = s.chatIndexRegistryAddress,
            storageDir = java.io.File(ctx.filesDir, "conet-chat"),
            signer = object : HistorySigner {
                override fun eip191(message: String): String {
                    if (!warmOwns(s)) throw IllegalStateException("warm_owner_changed")
                    val signature = BeamioConetChatSignBroker.signEip191ForAccount(s.eoa, message)
                    if (!warmOwns(s)) throw IllegalStateException("warm_owner_changed")
                    return signature
                }

                override fun eip712(typedData: JSONObject): String = throw IllegalStateException("not_used_by_prewarm")
            },
            dbRootProvider = { warmRoot(s) },
            log = { level, msg -> if (level == "warn") Log.w(TAG, msg) else Log.i(TAG, msg) },
        )

    private fun currentSession(): Session? = synchronized(lock) {
        session?.takeIf { !it.destroyed }
    }

    private fun sessionOwnsWallet(s: Session): Boolean =
        network.conet.chat.nativekey.AccountPointerEvents.owns(s.eoa, s.walletGeneration)

    private fun emitEvent(payload: JSONObject) {
        CommandAnswerGuard.keyOf(payload.opt("reqId"))?.let { answeredInCommand?.add(it) }
        val out = JSONObject().put("action", "chatModuleEvent").put("event", payload)
        // Asked here, on the emitting thread: the ack of a page sync command goes to its own channel; everything else to the latest chat command's.
        val replySink = router.replyFor(payload)
        main.post {
            if (replySink is ProbeReply && !replySink.accepts(payload)) return@post
            try {
                nativeObserver?.invoke(out)
            } catch (e: Exception) {
                Log.w(TAG, "observer failed: ${e.message}")
            }
            try {
                (replySink ?: router.events)?.invoke(out)
            } catch (e: Exception) {
                Log.w(TAG, "emit failed: ${e.message}")
            }
        }
    }

    /** The reqId as the page sent it (a string or an integer). The envelope has checked it (25.52AW.1); it is echoed unchanged (T-179). */
    private fun echoId(body: JSONObject): Any = body.opt("reqId") ?: JSONObject.NULL

    /** The SRP-04 write-failure envelope of pwaWalletSync (the reason at the top level). Other failures keep [ack]. */
    private fun writeFailedAck(reqId: Any?, reason: String?) {
        emitEvent(NativeSyncAck.writeFailedEnvelope(reqId, reason))
    }

    private fun ack(reqId: Any?, ok: Boolean, result: Any? = null, error: String? = null, reason: String? = null, shellInst: Long? = null) {
        val payload = JSONObject().put("type", "ack").put("reqId", reqId ?: JSONObject.NULL).put("ok", ok)
        // The shell's mark of the send this answer belongs to (contract row S1): only the send handlers pass it, taken from their own command.
        if (shellInst != null) payload.put(ShellInstanceEcho.FIELD, shellInst)
        if (ok && result != null) payload.put("result", result)
        // R2 (r2.4.8): a failure answer carries its cause as `result.reason`: a fixed word, never a phrase, a key or a path.
        if (!ok) payload.put("error", error ?: "error")
        if (!ok && reason != null) payload.put("result", JSONObject().put("reason", reason))
        emitEvent(payload)
    }

    /** not_ready with the honest reason: `result.reason` and `result.retryable`. Never "locked", never a missing record. */
    private fun notReadyAck(reqId: Any?, reason: String, shellInst: Long? = null) {
        val p = JSONObject().put("type", "ack").put("reqId", reqId ?: JSONObject.NULL).put("ok", false)
            .put("error", NoKeyGate.NOT_READY).put("result", NoKeyGate.notReadyResult(reason))
        if (shellInst != null) p.put(ShellInstanceEcho.FIELD, shellInst)
        emitEvent(p)
    }

    private fun statusPayload(status: String, detail: String?): JSONObject =
        JSONObject().put("status", status).also { if (!detail.isNullOrBlank()) it.put("detail", detail) }

    private fun objects(arr: JSONArray): List<JSONObject> =
        (0 until arr.length()).mapNotNull { arr.optJSONObject(it) }

    private fun parseNodes(raw: JSONArray): List<Node> {
        // The PWA `nodeInfo` carries `ip_addr`, native roster rows carry `ip`. A row with only a
        // domain is resolved through the chain roster in the store; without an IP an entry can
        // never be reached over HTTP.
        val rosterIpByDomain = HashMap<String, String>()
        appContext?.let { ctx ->
            for (kn in BeamioChatPgpStore.loadSiNodes(ctx)) {
                if (kn.domain.isNotEmpty()) rosterIpByDomain[kn.domain.uppercase()] = kn.ip
            }
        }
        val out = ArrayList<Node>()
        for (i in 0 until raw.length()) {
            val n = raw.optJSONObject(i) ?: continue
            var ip = n.optString("ip", "").ifBlank { n.optString("ip_addr", "") }
            val domain = n.optString("domain", "")
            if (BeamioSiCipherPost.normalizeIp(ip) == null && domain.isNotEmpty()) {
                rosterIpByDomain[domain.uppercase()]?.let { ip = it }
            }
            if (ip.isEmpty() && domain.isEmpty()) continue
            out.add(
                Node(
                    ip = ip,
                    domain = domain,
                    region = n.optString("region", ""),
                    armoredPublicKey = n.optString("armoredPublicKey", "")
                        .ifBlank { n.optString("pgpPublicKeyArmored", "") },
                ),
            )
        }
        return out
    }

    private fun normalizeAddress(raw: String): String = raw.trim().lowercase()

    private fun extractSendId(plaintext: String): String? {
        val obj = try {
            JSONObject(plaintext)
        } catch (_: Exception) {
            return null
        }
        obj.optString("sendId", "").takeIf { it.isNotEmpty() }?.let { return it }
        val inner = obj.optString("text", "")
        return try {
            JSONObject(inner).optString("sendId", "").takeIf { it.isNotEmpty() }
        } catch (_: Exception) {
            null
        }
    }
}
