package network.conet.chat.nativekey

import network.conet.chat.ConetChatCryptoUtil
import org.json.JSONObject
import java.security.SecureRandom

/**
 * A fake world for the first-identity tests of 0.2.34: an in-memory vault directory, a K store, a scripted chain with a mutable clock, and a poster
 * that records the submissions. No network, no transaction, no production key. The chain answer is read by [identity] at each read, so a test
 * can say what the chain shows before and after a submission.
 */
internal class FiWorld(val account: String = "0x" + "ab".repeat(20)) {
    val random = SecureRandom()
    val accountKey = ByteArray(32).also { it[31] = 1 }
    val route = "ABCDEF0123456789"
    val files = NativeTestFiles()
    val wrap = NativeTestWrap()
    var dev = PgpRestoreDevice("d", account, wrap, files)
    val kBackend = MemoryAccountPgpKBackend()
    var k = AccountPgpK(kBackend)

    /** The clock, in milliseconds. A test moves it forward to cross the silence bound. */
    var now = 1_700_000_000_000L

    /** What the registered-key read answers (the S1 read). */
    var keyRead: RegisteredKeyRead = RegisteredKeyRead.Absent

    /** J782 guard input: whether the chain holds a backup for this account (default: none). */
    var backupPresent: () -> Boolean = { false }
    var legacy: Boolean? = false
    var trustedLegacy: String? = null
    var routeId: String? = route
    var routeUnreadable = false

    /** What the identity read (the readback) answers, computed at each read. */
    var identity: () -> ChainIdentityRead = { ChainIdentityRead.Absent }
    var generated = 0
    var failOnGenerate = false
    var injectedKey: RecPgp? = null
    val posts = mutableListOf<JSONObject>()
    var postAnswer: () -> ChatRouteSubmit.Transport = { ChatRouteSubmit.Transport.Answer(200, "{\"ok\":true}") }
    val statuses = mutableListOf<FirstIdentityStatus>()
    val logs = mutableListOf<String>()
    var lock: () -> LockState = { LockState.UNLOCKED }
    var rotationPermit: RotationPermit? = null
    var rotationProbe: () -> RotationPermit? = { rotationPermit }
    var recoveryStillDefinitive: () -> Boolean = { true }

    /** The registered key of another account-holder (a key that is not this device's), on [route]. */
    fun otherKey(): RecPgp = RecKeys.generate(account, random)

    fun registeredOn(key: PgpIdentity?): ChainIdentityRead = if (key == null) ChainIdentityRead.Absent else
        ChainIdentityRead.Present(ChainIdentityView(key.fingerprint, key.subkeyKeyId, route))

    fun registeredKeyOf(other: RecPgp): RegisteredKeyRead.Present = RegisteredKeyRead.Present(
        RegisteredPgpKey(account, other.identity.fingerprint, other.identity.subkeyKeyId, other.publicArmor, 1L, RegisteredPgpKey.Source.SINGLE, 224422L, "0x684b0ac760cEE9c9b85de36d69746420648Cf9e2"),
    )

    fun coordinator(mode: FirstIdentityCoordinator.Mode = FirstIdentityCoordinator.Mode.FULL): FirstIdentityCoordinator = FirstIdentityCoordinator(
        eoa = account, dev = dev, k = k,
        readKey = { keyRead },
        readIdentity = { identity() },
        legacyKeyPresent = { legacy },
        legacyArmor = { trustedLegacy },
        generate = {
            if (failOnGenerate) throw AssertionError("a key was generated")
            generated++
            injectedKey?.let { NativePgpKeyGen.Generated(it.privateArmor, it.publicArmor, it.identity.fingerprint) } ?: NativePgpKeyGen.generate(account, random)
        },
        chooseRoute = { if (routeUnreadable) RouteChoice.Unreadable else routeId?.let { RouteChoice.Ok(it) } ?: RouteChoice.None },
        eoaKey = { accountKey.copyOf() },
        bases = listOf("https://beamio.test"),
        poster = ChatRouteSubmit.Poster { _, json, _ ->
            posts += JSONObject(json)
            postAnswer()
        },
        sleep = { true },
        pollDelaysMs = longArrayOf(1, 1, 1),
        nowMs = { now },
        flightEnter = { true },
        flightExit = { },
        log = { logs += it },
        emit = { statuses += it },
        lockState = { lock() },
        mode = mode,
        rotationPermit = rotationPermit,
        readRotationPermit = { rotationProbe() },
        recheckRecovery = { recoveryStillDefinitive() },
        chainBackupPresent = { backupPresent() },
    )

    /** The identity of the key that is pending now (null when the pending slot cannot be read or is empty). */
    fun pendingIdentity(): PgpIdentity? = dev.pending.identity()

    /** The identity of the active key (null when the active slot cannot be read or is empty). */
    fun activeIdentity(): PgpIdentity? = dev.active.identity()

    /** Puts a pending key with its metadata, as a completed write does (record, marker, then metadata). */
    fun pendingWithMeta(): RecPgp {
        val key = RecKeys.generate(account, random)
        check(dev.pending.put(account, key.privateArmor, "") == NativePgpVault.Put.OK)
        dev.writePendingMeta(PendingMeta("idem-test", 0L, "first"))
        return key
    }

    /** The names of the pending slot of this account. */
    fun pendingRec(): String = NativePgpVault.recName(account, NativePgpVault.Slot.PENDING)
    fun pendingMark(): String = NativePgpVault.markName(account, NativePgpVault.Slot.PENDING)
}

/** The SHA-256 of [bytes] as the vault writes its markers (lower-case hex). */
internal fun sha256HexOf(bytes: ByteArray): ByteArray = ConetChatCryptoUtil.toHex(java.security.MessageDigest.getInstance("SHA-256").digest(bytes)).toByteArray(Charsets.US_ASCII)
