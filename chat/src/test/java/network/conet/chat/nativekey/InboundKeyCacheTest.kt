package network.conet.chat.nativekey

import network.conet.chat.BeamioConetChatModule
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Inbound decryption opens the active PGP record once and keeps the opened key in memory. A held key costs no unwrap (the Keystore operation), and it
 * is never used after a change of the record, the owner, an identity clear or a UI lock. Every message is decrypted through a new vault object, as on
 * the device. Keys and messages are the synthetic vectors of the specification.
 */
class InboundKeyCacheTest {
    private val vectors = JSONObject(
        String(File(System.getenv("PGP_NATIVE_VECTORS") ?: "../spec/pgp-native-vectors.v1.json").readBytes(), Charsets.UTF_8),
    )
    private val otherOwner = "0x1111111111111111111111111111111111111111"

    private fun key(id: String) = vectors.getJSONObject("keys").getJSONObject(id)
    private fun message(id: String): JSONObject {
        val cases = vectors.getJSONArray("decrypt")
        return (0 until cases.length()).map { cases.getJSONObject(it) }.first { it.getString("id") == id }
    }

    /** Counts the unwraps and runs [onOpen] inside the next one. */
    private class CountingWrap(val inner: NativeTestWrap = NativeTestWrap()) : KeyWrap by inner {
        val opens = AtomicInteger(0)
        val onOpen = AtomicReference<(() -> Unit)?>(null)
        @Volatile var refuse = false

        override fun open(aad: ByteArray, sealed: ByteArray): ByteArray? {
            opens.incrementAndGet()
            onOpen.getAndSet(null)?.invoke()
            return if (refuse) null else inner.open(aad, sealed)
        }
    }

    private class SharedFiles(val inner: NativeTestFiles = NativeTestFiles()) : VaultFiles by inner {
        override fun read(name: String): ByteArray? = synchronized(inner) { inner.read(name) }
    }

    private inner class Device(val wrap: CountingWrap = CountingWrap()) {
        val files = SharedFiles()

        fun vault(slot: NativePgpVault.Slot = NativePgpVault.Slot.ACTIVE) = NativePgpVault(wrap, files, SYN_EOA, slot)

        fun store(id: String, passphrase: String = key(id).getString("passphrase"), slot: NativePgpVault.Slot = NativePgpVault.Slot.ACTIVE) =
            vault(slot).put(SYN_EOA, key(id).getString("privateArmored"), passphrase, overwrite = true)

        fun decrypt(id: String): NativePgp.Outcome = vault().decryptInbound(message(id).getString("armor"))

        /** The number of unwraps that [block] costs. */
        fun opensOf(block: () -> Unit): Int {
            val before = wrap.opens.get()
            block()
            return wrap.opens.get() - before
        }
    }

    private fun device(id: String = "ecc-pass") = Device().also { assertEquals(NativePgpVault.Put.OK, it.store(id)) }

    private fun assertOpens(id: String, outcome: NativePgp.Outcome) {
        assertEquals("$id ${outcome.code}", message(id).getJSONObject("expect").getString("text"), outcome.value)
    }

    @Before
    fun theAccountIsTheOwner() = AccountPointerEvents.notifyChanged(SYN_EOA)

    @After
    fun noOwnerIsLeft() = AccountPointerEvents.notifyChanged(null)

    // ---- hits ----

    @Test
    fun laterMessagesCostNoUnwrap() {
        val d = device()
        assertEquals("the first message opens the record", 1, d.opensOf { assertOpens("D-1", d.decrypt("D-1")) })
        assertEquals("no later message does", 0, d.opensOf {
            repeat(20) { assertOpens("D-1", d.decrypt("D-1")) }
            assertOpens("D-4", d.decrypt("D-4"))
            assertTrue(d.vault().decryptInboundLiteral(message("D-5").getString("armor")).ok)
        })
    }

    @Test
    fun aHeldKeyGivesTheSameAnswersAsTheOpenedRecord() {
        for ((id, text) in listOf("ecc-pass" to "D-1", "ecc-nopass" to "D-2", "rsa-pass" to "D-3")) {
            val d = device(id)
            assertOpens(text, d.decrypt(text))
            assertEquals("$id is held", 0, d.opensOf { assertOpens(text, d.decrypt(text)) })
        }
        val d = device()
        assertOpens("D-1", d.decrypt("D-1"))
        assertEquals(0, d.opensOf {
            assertEquals("not_recipient", d.decrypt("D-7").code)
            assertEquals("bad_message", d.decrypt("D-9").code)
            val damaged = message("D-8").getJSONObject("expect").getJSONArray("codeIn")
            assertTrue((0 until damaged.length()).map { damaged.getString(it) }.contains(d.decrypt("D-8").code))
        })
    }

    @Test
    fun onlyTheEncryptionKeysAreHeldWithoutTheirPassphrase() {
        val d = device()
        d.decrypt("D-1")
        val keys = held(d).ring.secretKeys.asSequence().toList()
        assertTrue(keys.filter { it.publicKey.isEncryptionKey }.all { it.keyEncryptionAlgorithm == 0 })
        val others = keys.filterNot { it.publicKey.isEncryptionKey }
        assertTrue("the signing key stays as it was stored", others.isNotEmpty() && others.all { it.keyEncryptionAlgorithm != 0 })
    }

    @Test
    fun aKeyThatDoesNotOpenIsNotHeld() {
        val d = Device()
        assertEquals(NativePgpVault.Put.OK, d.store("ecc-pass", passphrase = "not-the-passphrase"))
        assertEquals(2, d.opensOf { repeat(2) { assertEquals("bad_passphrase", d.decrypt("D-1").code) } })
        d.wrap.refuse = true
        assertEquals("pgp_locked", d.decrypt("D-1").code)
        d.wrap.refuse = false
        assertEquals(NativePgpVault.Put.OK, d.store("ecc-pass"))
        assertOpens("D-1", d.decrypt("D-1"))
    }

    @Test
    fun theOtherUsesOfTheRecordStillOpenIt() {
        val d = device()
        d.decrypt("D-1")
        assertEquals(1, d.opensOf { assertTrue(d.vault().state() is NativePgpVault.State.Ready) })
        assertEquals(1, d.opensOf { assertNotNull(d.vault().identity()) })
        assertEquals(1, d.opensOf { assertNotNull(d.vault().armorForMove()) })
        val pending = NativePgpVault.Slot.PENDING
        assertEquals(NativePgpVault.Put.OK, d.store("ecc-pass", slot = pending))
        assertEquals("a pending record is never held", 2, d.opensOf {
            repeat(2) { assertTrue(d.vault(pending).decryptInbound(message("D-1").getString("armor")).ok) }
        })
    }

    @Test
    fun messagesArrivingTogetherOpenTheRecordOnce() {
        val d = device()
        val inside = CountDownLatch(1)
        val release = CountDownLatch(1)
        d.wrap.onOpen.set { inside.countDown(); release.await(20, TimeUnit.SECONDS) }
        val outcomes = CopyOnWriteArrayList<NativePgp.Outcome>()
        fun reader() = Thread { outcomes += d.decrypt("D-1") }.apply { isDaemon = true; start() }
        val opens = d.opensOf {
            val first = reader()
            assertTrue(inside.await(10, TimeUnit.SECONDS))
            val others = List(4) { reader() }
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
            while (others.any { it.state != Thread.State.WAITING } && System.nanoTime() < deadline) Thread.sleep(5)
            assertTrue("the others wait for the first", others.all { it.state == Thread.State.WAITING })
            release.countDown()
            (others + first).forEach { it.join(10_000) }
        }
        assertEquals(5, outcomes.size)
        outcomes.forEach { assertOpens("D-1", it) }
        assertEquals(1, opens)
    }

    // ---- invalidation ----

    /** The files are replaced without this object's knowledge, so only the signature of the files can tell. */
    @Test
    fun aRecordChangedOnDiskIsOpenedAgain() {
        val d = device()
        assertOpens("D-1", d.decrypt("D-1"))
        val next = Device(d.wrap).also { it.store("ecc-nopass") }
        assertOpens("D-1", d.decrypt("D-1"))
        d.files.inner.map.putAll(next.files.inner.map)
        assertEquals("the old key is not used", "not_recipient", d.decrypt("D-1").code)
        assertOpens("D-2", d.decrypt("D-2"))
    }

    @Test
    fun theRecordChecksComeBeforeTheHeldKey() {
        val d = device()
        d.decrypt("D-1")
        val marker = d.files.inner.map.remove(NativePgpVault.markName(SYN_EOA))!!
        assertEquals("pgp_locked", d.decrypt("D-1").code)
        d.files.inner.map[NativePgpVault.markName(SYN_EOA)] = marker
        assertOpens("D-1", d.decrypt("D-1"))
        assertTrue(d.vault().forget())
        assertEquals("no_pgp_key", d.decrypt("D-1").code)
    }

    @Test
    fun aWriteDropsTheKeyAlsoWhenItIsRolledBack() {
        val d = device()
        d.decrypt("D-1")
        assertEquals(NativePgpVault.Put.OK, d.store("ecc-nopass"))
        assertEquals("not_recipient", d.decrypt("D-1").code)
        assertOpens("D-2", d.decrypt("D-2"))

        // The readback of the next write sees other bytes once, so the previous record is put back with the same signature.
        var armed = true
        d.wrap.inner.openOverride = { plain -> if (armed) { armed = false; ByteArray(32) { 1 } } else plain }
        assertEquals(NativePgpVault.Put.READBACK_FAILED, d.store("ecc-pass"))
        assertEquals("the restored record is opened again", 1, d.opensOf { assertOpens("D-2", d.decrypt("D-2")) })
    }

    @Test
    fun anOwnerChangeDropsTheKeyAlsoWhenTheOwnerComesBack() {
        val d = device()
        d.decrypt("D-1")
        AccountPointerEvents.notifyChanged(otherOwner)
        assertEquals("the key of an account that is not the owner is not held", 2, d.opensOf { repeat(2) { assertOpens("D-1", d.decrypt("D-1")) } })
        AccountPointerEvents.establishVerifiedOwner(SYN_EOA, AccountPointerEvents.generation())
        assertEquals(1, d.opensOf { repeat(2) { assertOpens("D-1", d.decrypt("D-1")) } })
        AccountPointerEvents.notifyChanged(null)
        assertEquals("with no owner nothing is held", 2, d.opensOf { repeat(2) { assertOpens("D-1", d.decrypt("D-1")) } })
    }

    @Test
    fun aUiLockDropsTheKeyAndTheNextMessageOpensTheRecordAgain() {
        val d = device()
        d.decrypt("D-1")
        val before = held(d)
        BeamioConetChatModule.uiLockState(locked = false)
        assertEquals("only a lock drops it", 0, d.opensOf { assertOpens("D-1", d.decrypt("D-1")) })
        BeamioConetChatModule.uiLockState(locked = true)
        assertEquals(1, d.opensOf { assertOpens("D-1", d.decrypt("D-1")) })
        assertNotSame("the key from before the lock is not used", before, held(d))
        assertEquals("a locked account still receives", 0, d.opensOf { assertOpens("D-1", d.decrypt("D-1")) })
    }

    @Test
    fun aKeyBeingOpenedDuringALockIsNotKept() {
        val d = device()
        d.wrap.onOpen.set { BeamioConetChatModule.uiLockState(locked = true) }
        assertEquals(1, d.opensOf { assertOpens("D-1", d.decrypt("D-1")) })
        assertEquals("the late result was refused", 1, d.opensOf { assertOpens("D-1", d.decrypt("D-1")) })
        assertEquals(0, d.opensOf { assertOpens("D-1", d.decrypt("D-1")) })
    }

    @Test
    fun aKeyOpenedFromFilesThatCannotBeConfirmedIsNotKept() {
        val d = device()
        d.decrypt("D-1")
        val secret = held(d)
        InboundKeyCache.invalidate()
        for (now in listOf(null, "another signature")) {
            val claim = InboundKeyCache.claim(SYN_EOA, "signature") as InboundKeyCache.Claim.Open
            InboundKeyCache.settle(claim, secret) { now }
        }
        val claim = InboundKeyCache.claim(SYN_EOA, "signature") as InboundKeyCache.Claim.Open
        InboundKeyCache.settle(claim, secret) { "signature" }
        assertTrue(InboundKeyCache.claim(SYN_EOA, "signature") is InboundKeyCache.Claim.Held)
    }

    @Test
    fun anIdentityClearDropsTheKeyBeforeItActs() {
        val module = File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText(Charsets.UTF_8)
        val body = module.substringAfter("private fun clearIdentity(").substringBefore("private fun finishClearIdentity(")
        val drop = body.indexOf("InboundKeyCache.invalidate()")
        assertTrue(drop >= 0 && drop < body.indexOf("identityClear(ctx, eoa)"))
    }

    @Test
    fun theCacheNeitherLogsNorStores() {
        val source = File("src/main/java/network/conet/chat/nativekey/InboundKeyCache.kt").readText(Charsets.UTF_8)
        for (word in listOf("Log.", "println", "VaultFiles", "SharedPreferences", "FileOutputStream", "emitEvent")) assertFalse(word, source.contains(word))
    }

    /** The key now held for the current files. */
    private fun held(d: Device): NativePgp.Secret =
        (InboundKeyCache.claim(SYN_EOA, d.vault().fileSignature()!!) as InboundKeyCache.Claim.Held).secret
}
