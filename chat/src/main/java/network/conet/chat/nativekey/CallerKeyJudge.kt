package network.conet.chat.nativekey

import network.conet.chat.BeamioOwnRouteCheck
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Callable
import java.util.concurrent.Executors

/**
 * The caller key judgement of an incoming call. The SDK judges the caller's key itself; the page does not.
 *
 * The steps, fixed (the chain judgement of the call-key rules):
 *  1. one read of the caller's AddressPGP record from the primary endpoint, CoNET L1 chain only. A read that fails, a wrong chain id, or a
 *     malformed answer is [Verdict.UNCONFIRMED]. A read that answers is a result: no record, or a record whose armor is not a usable public key
 *     (unparseable, or primary-only), is [Verdict.DENY_MISMATCH].
 *  2. the record holds a key: the caller's own route on the chain, `searchKey(callerEoa)` read at the block of the record ([routeOf]), must be a
 *     route. A failed read, an empty route, or a route that does not decode is [Verdict.UNCONFIRMED], before the pin is compared; nothing is written.
 *  3. a pin of this contact that equals the primary fingerprint passes as [Verdict.PASS_SAME], once the encryption subkey among the subkeys
 *     verifies ([EncryptionSubkey.selectable]). A binding that does not verify is a deny; a binding this side cannot verify is unconfirmed.
 *  4. otherwise the chain conditions: the key holds exactly one subkey, that subkey is a valid encryption subkey ([EncryptionSubkey.sole]), the read
 *     comes from the whitelisted contract on chain 224422, it was made for the caller's address, and the record's key ID is that subkey's. All hold:
 *     [Verdict.PASS_FIRST_CONTACT] (no pin before) or [Verdict.PASS_CHANGED] (a different pin before, kept as `prev`), and the new pin is stored.
 *     Any one fails: [Verdict.DENY_MISMATCH], and the stored pin is left as it was.
 *
 * Nothing is trusted on an ambiguity. A failed store write does not change a pass (the chain conditions already held); it is only the pin that is lost.
 */
internal object CallerKeyJudge {
    enum class Verdict(val wire: String) {
        PASS_SAME("pass_same"),
        PASS_FIRST_CONTACT("pass_first_contact"),
        PASS_CHANGED("pass_changed"),
        DENY_MISMATCH("deny_mismatch"),
        UNCONFIRMED("unconfirmed");

        val passed: Boolean get() = this == PASS_SAME || this == PASS_FIRST_CONTACT || this == PASS_CHANGED
    }

    private const val SCHEME = "openpgp:"
    private val HEX = Regex("^[0-9a-f]+$")

    /** A pin the offline release accepts: `openpgp:` and 40 lower-case hex digits (ruling r4 item 9); any other length is not valid. */
    private val OFFLINE_FP = Regex("^openpgp:[0-9a-f]{40}$")

    /** The whitelisted AddressPGP contract on CoNET L1, in lower case. */
    private const val WHITELIST = "0x684b0ac760cee9c9b85de36d69746420648cf9e2"

    /**
     * The read's source is the whitelisted contract on chain 224422, queried for the caller: the three conditions of the PWA's chainRecordTrusted.
     * A null source, a chain id that is not the number 224422, another contract, or another queried address does not pass.
     */
    internal fun sourceTrusted(source: ReadSource?, caller: String): Boolean {
        val s = source ?: return false
        return caller.isNotEmpty() && s.chainId == AddressPgpChain.CONET_CHAIN_ID &&
            s.contract?.lowercase() == WHITELIST && s.queriedAddress?.lowercase() == caller
    }

    /**
     * Judges [callerEoa] for the local account [localEoa]. [store] holds the local account's pins; [rpcFor] is the transport (production: HTTP,
     * tests: a fixed answer). [epoch] is the account's clear generation read ([CallKeyStore.epochOf]) when the judgement was requested: a pin is
     * written only while the account was not cleared since then. The route is read from the chain by the judgement itself ([routeOf]).
     * [afterRead] adjusts the chain once it is read; the production path passes the identity, the vector run passes the case's source.
     */
    fun judge(
        callerEoa: String,
        localEoa: String,
        nowMs: Long,
        store: CallKeyStore,
        config: AddressPgpConfig = AddressPgpConfig.judgement,
        rpcFor: (RegistryEndpoint) -> AddressPgpRead.Rpc,
        epoch: Long,
        afterRead: (AddressPgpChain) -> AddressPgpChain = { it },
        clockMs: () -> Long = { System.nanoTime() / 1_000_000L },
        sleepMs: (Long) -> Unit = { Thread.sleep(it) },
        quick: Boolean = false,
        budgetMs: Long = ReadSchedule.JUDGEMENT.budgetMs,
        commit: () -> Boolean = { true },
        parallel: Boolean = true,
        routeSink: ((BeamioOwnRouteCheck.ChainRoute.Ok) -> Unit)? = null,
        onNodesDown: () -> Unit = {},
        onRecordRead: () -> Unit = {},
    ): Verdict {
        val caller = callerEoa.lowercase()
        val primaryEndpoint = config.endpoints.firstOrNull() ?: return Verdict.UNCONFIRMED
        // One read policy for the whole judgement (CoNET RPC rules 1–3). The reject path uses its own 8-second table (r2 §2.2).
        val schedule = if (quick) ReadSchedule.REJECT else ReadSchedule.forBudget(budgetMs)
        val policy = ReadRetryPolicy(primaryEndpoint, config.endpoints.getOrNull(1), rpcFor, schedule, clockMs, sleepMs)
        val rpc = policy.rpc()
        var reads = readPass(rpc, parallel, config, caller, onRecordRead)
        // Ruling r4 item 8: once a request has moved to the secondary, everything is read again from the first phase, the chain id included. A
        // value the secondary already gave is not asked for twice.
        if (policy.onSecondary && (reads.chain != null || reads.block != null)) reads = readPass(rpc, parallel, config, caller, onRecordRead)
        if (reads.chain == null && reads.block == null) {
            // The internal fact of the offline release (ruling r4 item 2): both endpoints were sent a request, every failure was transport
            // class, and nothing was ever answered. It is not a verdict: each entry that verified the offer itself decides with its own pin.
            if (!policy.answered && policy.onlyTransportFailures() && policy.bothEndpointsTried()) onNodesDown()
            return Verdict.UNCONFIRMED
        }
        if (reads.chain?.removePrefix("0x")?.toLongOrNull(16) != AddressPgpChain.CONET_CHAIN_ID) return Verdict.UNCONFIRMED
        val block = reads.number ?: return Verdict.UNCONFIRMED
        val recordHex = reads.record ?: return Verdict.UNCONFIRMED
        val routeReply = reads.route
        val chain = afterRead(AddressPgpChain.judged(caller, config, block, recordHex) ?: return Verdict.UNCONFIRMED)
        if (!chain.answeredRecord()) return Verdict.UNCONFIRMED
        val key = (chain.registeredKey() as? RegisteredKeyRead.Present)?.key ?: return Verdict.DENY_MISMATCH
        val route = try {
            BeamioOwnRouteCheck.decodeSearchKeyResult(routeReply ?: return Verdict.UNCONFIRMED)
        } catch (_: Exception) {
            null
        }
        if (route !is BeamioOwnRouteCheck.ChainRoute.Ok) return Verdict.UNCONFIRMED
        routeSink?.invoke(route)
        val primary = SCHEME + key.fingerprint.lowercase()
        val account = when (val r = store.read(localEoa)) {
            is CallKeyStore.Read.Ok -> r.account
            else -> CallKeyStore.Account(localEoa.lowercase())
        }
        val stored = account.contacts[caller]
        if (stored != null && stored.fp == primary) {
            return when (val r = EncryptionSubkey.pinnedChoice(key.publicArmor, nowMs)) {
                is EncryptionSubkey.Reading.Usable -> Verdict.PASS_SAME
                is EncryptionSubkey.Reading.Denied -> Verdict.DENY_MISMATCH
            }
        }
        val enc = when (val r = EncryptionSubkey.sole(key.publicArmor, nowMs)) {
            is EncryptionSubkey.Reading.Usable -> r.selected
            is EncryptionSubkey.Reading.Denied -> return Verdict.DENY_MISMATCH
        }
        val listed = key.chainId == AddressPgpChain.CONET_CHAIN_ID && key.contract == WHITELIST
        val ownRecord = key.account == caller
        val recordId = chain.recordPgpKeyId()
        val sourced = sourceTrusted(chain.readSource(), caller)
        if (!(listed && ownRecord && sourced && keyIdMatchesFingerprint(recordId, enc.fingerprint))) return Verdict.DENY_MISMATCH
        // The round is committed before anything is written. A round the flow has already closed (bound, queue cap) records nothing (plan 3.2).
        if (!commit()) return Verdict.UNCONFIRMED
        account.pin(
            caller,
            CallKeyStore.Pin(
                fp = primary,
                encFp = enc.fingerprint,
                recordKeyId = normHex(recordId),
                chainId = key.chainId,
                pinnedAt = nowMs,
                via = if (stored == null) "first_contact" else "changed",
                prev = stored?.fp,
            ),
        )
        store.writeIfCurrent(account, nowMs, epoch)
        return if (stored == null) Verdict.PASS_FIRST_CONTACT else Verdict.PASS_CHANGED
    }

    /** One pass over the two phases of a judgement. A null field was not read. */
    private class ReadPass(val chain: String?, val block: String?, val number: Long?, val record: String?, val route: String?)

    private fun readPass(
        rpc: AddressPgpRead.Rpc,
        parallel: Boolean,
        config: AddressPgpConfig,
        caller: String,
        onRecordRead: () -> Unit,
    ): ReadPass {
        // Phase 1: the chain id and the block, in parallel.
        val (chainReply, blockReply) = JudgementReads.both(parallel,
            { rpc.call("eth_chainId", JSONArray()) as? String },
            { rpc.call("eth_blockNumber", JSONArray()) as? String },
        )
        val number = blockReply?.takeIf { it.startsWith("0x") }?.removePrefix("0x")?.toLongOrNull(16)
        if (number == null || chainReply?.removePrefix("0x")?.toLongOrNull(16) != AddressPgpChain.CONET_CHAIN_ID) {
            return ReadPass(chainReply, blockReply, number, null, null)
        }
        val tag = "0x" + number.toString(16)
        // Phase 2: the record and the caller's own route, at that block, in parallel (the route and the record are one read at one block).
        val (recordReply, routeReply) = JudgementReads.both(parallel,
            {
                val call = JSONObject().put("to", config.contract).put("data", AddressPgpRead.encodeCall(AddressPgpRead.SIG_PGP_KEYS, caller))
                rpc.call("eth_call", JSONArray().put(call).put(tag)) as? String
            },
            {
                val call = JSONObject().put("to", config.contract).put("data", BeamioOwnRouteCheck.searchKeyCallData(caller))
                rpc.call("eth_call", JSONArray().put(call).put(tag)) as? String
            },
        )
        // Ruling r4 item 3: a record that decodes, once read, bars the offline release of this call for every later round.
        if (recordReply != null && AddressPgpChain.judged(caller, config, number, recordReply) != null) onRecordRead()
        return ReadPass(chainReply, blockReply, number, recordReply, routeReply)
    }

    /**
     * The offline pass: the caller's pin in this account names a usable key on chain 224422. Only a read of the pin: no write, no pin update.
     * A missing, unreadable, malformed or other-chain pin is unconfirmed. Only an entry that verified the offer itself may ask (ruling A1).
     */
    fun offlinePass(store: CallKeyStore, localEoa: String, caller: String): Verdict {
        val account = (store.read(localEoa) as? CallKeyStore.Read.Ok)?.account ?: return Verdict.UNCONFIRMED
        val stored = account.contacts[caller] ?: return Verdict.UNCONFIRMED
        if (!OFFLINE_FP.matches(stored.fp) || stored.chainId != AddressPgpChain.CONET_CHAIN_ID) return Verdict.UNCONFIRMED
        return Verdict.PASS_SAME
    }

    /**
     * The caller's own route on the chain (method A): `searchKey(caller)` from the primary endpoint at [block], the block the record was read
     * at, so the route and the record are one read. The reply is decoded by the own-route decoder; only an Ok route passes. A failed call, a missing
     * reply and a reply that does not decode are returned as an error, never as a route.
     */
    internal fun routeOf(
        config: AddressPgpConfig,
        rpcFor: (RegistryEndpoint) -> AddressPgpRead.Rpc,
        caller: String,
        block: Long,
    ): BeamioOwnRouteCheck.ChainRoute {
        val ep = config.endpoints.firstOrNull() ?: return BeamioOwnRouteCheck.ChainRoute.Error("endpoints")
        return try {
            val call = JSONObject().put("to", config.contract).put("data", BeamioOwnRouteCheck.searchKeyCallData(caller))
            val reply = rpcFor(ep).call("eth_call", JSONArray().put(call).put("0x" + block.toString(16))) as? String
                ?: return BeamioOwnRouteCheck.ChainRoute.Error("no_reply")
            BeamioOwnRouteCheck.decodeSearchKeyResult(reply)
        } catch (e: Exception) {
            BeamioOwnRouteCheck.ChainRoute.Error("call_failed")
        }
    }

    /**
     * True when the record's key ID is the key in use: 16 hex digits (the low 64 bits of a v4 fingerprint, the high 64 bits of a v6 one) or the full
     * fingerprint. Case and a 0x prefix are ignored; anything else does not match. The same rule as the PWA's `keyIdMatchesFingerprint`.
     */
    internal fun keyIdMatchesFingerprint(recordKeyId: String?, fingerprint: String): Boolean {
        val id = normHex(recordKeyId)
        val fp = normHex(fingerprint)
        if (!HEX.matches(id) || !HEX.matches(fp)) return false
        return when (fp.length) {
            40 -> id == fp || (id.length == 16 && fp.endsWith(id))
            64 -> id == fp || (id.length == 16 && fp.startsWith(id))
            else -> false
        }
    }

    private fun normHex(value: String?): String = (value ?: "").trim().lowercase().removePrefix("0x")
}

/**
 * Runs the two reads of a judgement phase at once (plan r2 §2.1: the phases are parallel). Each read keeps its own policy caps, so the phase ends
 * within the schedule. A failed read is null; neither read can throw out of the phase.
 */
internal object JudgementReads {
    private val pool = Executors.newCachedThreadPool { r -> Thread(r, "callkey-phase").apply { isDaemon = true } }

    /** [parallel] false runs the two reads one after the other (the tests use it: their clock is a fake, and it must not move from two threads). */
    fun <A, B> both(parallel: Boolean, a: () -> A?, b: () -> B?): Pair<A?, B?> {
        if (!parallel) {
            val ra = try { a() } catch (_: Exception) { null }
            val rb = try { b() } catch (_: Exception) { null }
            return Pair(ra, rb)
        }
        val fa = pool.submit(Callable { try { a() } catch (_: Exception) { null } })
        val fb = pool.submit(Callable { try { b() } catch (_: Exception) { null } })
        return Pair(fa.get(), fb.get())
    }
}
