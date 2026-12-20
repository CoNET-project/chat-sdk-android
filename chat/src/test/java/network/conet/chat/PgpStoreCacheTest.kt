package network.conet.chat

import android.content.SharedPreferences
import network.conet.chat.BeamioChatPgpStore.SiNode
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * The PGP store keeps its opened files and decoded public material in memory. Repeated reads cost nothing, every write is seen by the next
 * read, a read that overlaps a write is never kept, one account never answers for another, and a private key is never kept. Synthetic data only.
 */
class PgpStoreCacheTest {

    private val accountA = "0x1111111111111111111111111111111111111111"
    private val accountB = "0x2222222222222222222222222222222222222222"
    private val routeA = armor("ROUTE-A")
    private val routeB = armor("ROUTE-B")
    private val routeNew = armor("ROUTE-NEW")
    private val privateMarker = "SYNTHETIC-PRIVATE-MARKER"

    private fun armor(body: String) = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n$body\n-----END PGP PUBLIC KEY BLOCK-----"

    /** In-memory preference file. It counts reads, and runs a hook after a value was read or before a commit takes effect. */
    private class FakePrefs : SharedPreferences {
        val values = ConcurrentHashMap<String, String>()
        val gets = AtomicInteger(0)
        val commits = AtomicInteger(0)
        @Volatile var commitAnswer = true
        @Volatile var commitError: RuntimeException? = null
        @Volatile var readError: RuntimeException? = null
        private val afterGet = ConcurrentHashMap<String, () -> Unit>()
        private val beforeCommit = AtomicReference<(() -> Unit)?>(null)

        /** Runs [hook] once, after the next read of [key] has taken its value. */
        fun onceAfterGet(key: String, hook: () -> Unit) { afterGet[key] = hook }
        fun onceBeforeCommit(hook: () -> Unit) { beforeCommit.set(hook) }

        override fun getString(key: String?, defValue: String?): String? {
            gets.incrementAndGet()
            readError?.let { readError = null; throw it }
            val value = values[key!!] ?: defValue
            afterGet.remove(key)?.invoke()
            return value
        }

        override fun getAll(): Map<String, *> = values.toMap()
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? = defValues
        override fun getInt(key: String?, defValue: Int): Int = defValue
        override fun getLong(key: String?, defValue: Long): Long = defValue
        override fun getFloat(key: String?, defValue: Float): Float = defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = defValue
        override fun contains(key: String?): Boolean = values.containsKey(key!!)
        override fun edit(): SharedPreferences.Editor = Editor()
        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}

        private inner class Editor : SharedPreferences.Editor {
            private val pending = LinkedHashMap<String, String?>()
            override fun putString(key: String?, value: String?): SharedPreferences.Editor { pending[key!!] = value; return this }
            override fun putStringSet(key: String?, values: MutableSet<String>?): SharedPreferences.Editor = this
            override fun putInt(key: String?, value: Int): SharedPreferences.Editor = this
            override fun putLong(key: String?, value: Long): SharedPreferences.Editor = this
            override fun putFloat(key: String?, value: Float): SharedPreferences.Editor = this
            override fun putBoolean(key: String?, value: Boolean): SharedPreferences.Editor = this
            override fun remove(key: String?): SharedPreferences.Editor { pending[key!!] = null; return this }
            override fun clear(): SharedPreferences.Editor = this
            override fun commit(): Boolean {
                beforeCommit.getAndSet(null)?.invoke()
                commits.incrementAndGet()
                // As on the device, the values in memory change even when writing the file fails.
                for ((k, v) in pending) { if (v == null) values.remove(k) else values[k] = v }
                commitError?.let { throw it }
                return commitAnswer
            }
            override fun apply() { commit() }
        }
    }

    /** The encrypted and the plain files by name, with the number of times each encrypted file was opened. */
    private class Files {
        val secure = ConcurrentHashMap<String, FakePrefs>()
        val plain = ConcurrentHashMap<String, FakePrefs>()
        val opens = AtomicInteger(0)
        val broken: MutableSet<String> = ConcurrentHashMap.newKeySet()

        val legacy: FakePrefs get() = file(LEGACY)
        fun group(account: String): FakePrefs = file(LEGACY + BeamioChatPgpStore.groupSuffix(account))
        fun file(name: String): FakePrefs = secure.getOrPut(name) { FakePrefs() }
        fun reads(): Int = secure.values.sumOf { it.gets.get() }

        val cache = BeamioChatPgpStore.Cache(
            openSecure = { name ->
                opens.incrementAndGet()
                if (name in broken) throw IllegalStateException("synthetic open failure")
                file(name)
            },
            openPlain = { name -> plain.getOrPut(name) { FakePrefs() } },
        )
    }

    private fun upsertBody(account: String, route: String) = JSONObject().put("eoa", account).put("routePublicKeyArmor", route)

    private fun seeded(): Files = Files().also { f ->
        f.legacy.values["recipientEoaWeb"] = accountA
        f.legacy.values["entryDomainsJson"] = "[\"a.example\"]"
        f.legacy.values["siNodesJson"] = BeamioChatPgpStore.encodeSiNodes(listOf(SiNode("10.0.0.1", "one", "", armor("N1"))))
        f.legacy.values["mailboxIp"] = "10.0.0.9"
        f.group(accountA).values["mailboxRoutePublicArmor"] = routeA
        f.group(accountB).values["mailboxRoutePublicArmor"] = routeB
    }

    private fun inThread(block: () -> Unit): Thread = Thread(block).apply { isDaemon = true; start() }

    /** Runs [block] on another thread and waits for its end, so a lock held by the calling reader shows up as a failure here. */
    private fun onOtherThread(block: () -> Unit) {
        val t = inThread(block)
        t.join(10_000)
        assertFalse("the other thread is not blocked by the reader", t.isAlive)
    }

    // ---- hits ----

    @Test
    fun repeatedReadsOpenAndDecodeNothingMore() {
        val f = seeded()
        fun readAll() = listOf(
            f.cache.secrets(), f.cache.siNodes(), f.cache.mailboxIp(), f.cache.legacyRoute(),
            f.cache.accountSecrets(accountA), f.cache.groupRoute(accountA), f.cache.calleeRoute(accountA),
        )
        val first = readAll()
        assertEquals(routeA, first.last())
        val opens = f.opens.get()
        val reads = f.reads()
        assertEquals("one open for the legacy file and one for the group", 2, opens)
        repeat(50) { assertEquals(first, readAll()) }
        assertEquals("no file is opened again", opens, f.opens.get())
        assertEquals("no value is decoded again", reads, f.reads())
    }

    @Test
    fun theKeptListsCannotBeChangedByACaller() {
        val f = seeded()
        for (list in listOf<List<Any>>(f.cache.siNodes(), f.cache.secrets().siNodes, f.cache.secrets().entryDomains)) {
            try {
                @Suppress("UNCHECKED_CAST")
                (list as MutableList<Any>).clear()
                fail("the kept list was changed")
            } catch (_: UnsupportedOperationException) {
                // expected
            }
        }
        assertEquals(1, f.cache.siNodes().size)
        assertEquals(listOf("a.example"), f.cache.secrets().entryDomains)
    }

    // ---- plain fallback and failures ----

    @Test
    fun thePlainFallbackIsNotKeptAndTheEncryptedFileIsUsedOnceItOpens() {
        val f = seeded()
        f.broken.add(LEGACY)
        f.plain.getOrPut(PLAIN) { FakePrefs() }.values["mailboxIp"] = "10.0.0.2"
        assertEquals("10.0.0.2", f.cache.mailboxIp())
        assertEquals("10.0.0.2", f.cache.mailboxIp())
        assertEquals("each read tries the encrypted file again", 2, f.opens.get())
        assertFalse("nothing is saved to the plain file", f.cache.save(BeamioChatPgpStore.Secrets(eoa = accountB)))
        f.broken.clear()
        assertEquals("the encrypted file is used", "10.0.0.9", f.cache.mailboxIp())
        assertTrue("and written", f.cache.save(BeamioChatPgpStore.Secrets(eoa = accountB)))
        assertEquals(accountB, f.legacy.values["recipientEoaWeb"])
        assertFalse(f.plain.getValue(PLAIN).values.containsKey("recipientEoaWeb"))
    }

    @Test
    fun anUpsertWritesNothingWhenTheGroupFileCannotBeOpened() {
        val f = seeded()
        f.broken.add(LEGACY + BeamioChatPgpStore.groupSuffix(accountB))
        assertFalse(f.cache.upsert(upsertBody(accountB, routeNew)))
        assertEquals("the account is not switched", accountA, f.cache.secrets().eoa)
        assertTrue("no route goes to a plain file", f.plain.values.all { it.values.isEmpty() })
    }

    @Test
    fun unreadableEntryDomainsFailEachTimeAndAreNotKept() {
        val f = seeded()
        f.legacy.values["entryDomainsJson"] = "not json"
        repeat(2) {
            val before = f.reads()
            try {
                f.cache.secrets()
                fail("an unreadable list is unknown, not empty")
            } catch (_: IOException) {
                // expected
            }
            assertTrue("the failure is read from the file each time", f.reads() > before)
        }
        assertNull("the callee route is refused", f.cache.calleeRoute(accountA))
        assertEquals("the roster does not depend on the entry domains", 1, f.cache.siNodes().size)
        f.legacy.values["entryDomainsJson"] = "[\"b.example\"]"
        assertEquals(listOf("b.example"), f.cache.secrets().entryDomains)
    }

    @Test
    fun aFailedDecodeOpensTheFileAgain() {
        val f = seeded()
        f.legacy.readError = SecurityException("synthetic decode failure")
        try {
            f.cache.mailboxIp()
            fail("the failure reaches the caller")
        } catch (_: SecurityException) {
            // expected
        }
        assertEquals("10.0.0.9", f.cache.mailboxIp())
        assertEquals(2, f.opens.get())
    }

    // ---- writes ----

    @Test
    fun everyWriteIsSeenByTheNextRead() {
        val f = seeded()
        assertEquals(accountA, f.cache.secrets().eoa)
        assertTrue(f.cache.save(BeamioChatPgpStore.Secrets(eoa = accountB, entryDomains = listOf("c.example"))))
        assertEquals("save", accountB, f.cache.secrets().eoa)
        assertEquals("save", listOf("c.example"), f.cache.secrets().entryDomains)

        assertEquals(routeA, f.cache.groupRoute(accountA))
        assertEquals(routeA, f.cache.accountSecrets(accountA).routePublicKeyArmor)
        assertTrue(f.cache.upsert(upsertBody(accountA, routeNew).put("entryDomains", JSONArray().put("d.example"))))
        assertEquals("upsert", accountA, f.cache.secrets().eoa)
        assertEquals("upsert", listOf("d.example"), f.cache.secrets().entryDomains)
        assertEquals("upsert, group route", routeNew, f.cache.groupRoute(accountA))
        assertEquals("upsert, account", routeNew, f.cache.accountSecrets(accountA).routePublicKeyArmor)

        assertEquals(listOf("10.0.0.1"), f.cache.siNodes().map { it.ip })
        assertEquals("10.0.0.9", f.cache.mailboxIp())
        assertTrue(f.cache.storeRoster(listOf(SiNode("10.0.0.5")), "10.0.0.6"))
        assertEquals("roster", listOf("10.0.0.5"), f.cache.siNodes().map { it.ip })
        assertEquals("roster", "10.0.0.6", f.cache.mailboxIp())
        assertEquals("roster", "10.0.0.6", f.cache.secrets().mailboxIp)
    }

    @Test
    fun aFailedCommitIsFollowedByAFreshRead() {
        val f = seeded()
        f.legacy.commitAnswer = false
        assertEquals("10.0.0.9", f.cache.mailboxIp())
        var before = f.reads()
        assertFalse(f.cache.storeRoster(listOf(SiNode("10.0.0.5")), "10.0.0.6"))
        assertEquals("10.0.0.6", f.cache.mailboxIp())
        assertTrue("a commit that answers false", f.reads() > before)

        f.legacy.commitError = IllegalStateException("synthetic commit failure")
        before = f.reads()
        try {
            f.cache.storeRoster(listOf(SiNode("10.0.0.5")), "10.0.0.7")
            fail("the failure reaches the caller")
        } catch (_: IllegalStateException) {
            // expected
        }
        assertEquals("10.0.0.7", f.cache.mailboxIp())
        assertTrue("a commit that throws", f.reads() > before)
    }

    // ---- overlapping reads and writes ----

    @Test
    fun aReadThatBeganBeforeAWriteIsNotKept() {
        val f = seeded()
        // The read has taken the old account when the whole write happens on another thread.
        f.legacy.onceAfterGet("recipientEoaWeb") { onOtherThread { assertTrue(f.cache.upsert(upsertBody(accountB, routeNew))) } }
        val overlapped = f.cache.secrets()
        assertEquals("the next read gives the new account", accountB, f.cache.secrets().eoa)
        assertEquals("the overlapped read started again", accountB, overlapped.eoa)
    }

    @Test
    fun aReadThatBeganBeforeAnInvalidateIsNotKept() {
        val f = seeded()
        f.legacy.onceAfterGet("mailboxIp") {
            f.legacy.values["mailboxIp"] = "10.0.0.3"
            onOtherThread { f.cache.invalidate() }
        }
        assertEquals("10.0.0.3", f.cache.mailboxIp())
        assertEquals("10.0.0.3", f.cache.mailboxIp())
    }

    @Test
    fun anAccountReadNeverMixesTheTwoFilesOfOneUpsert() {
        val f = seeded()
        // The legacy record is read, then both files change, then the group would be read.
        f.legacy.onceAfterGet("recipientEoaWeb") { onOtherThread { f.cache.upsert(upsertBody(accountB, routeNew)) } }
        val s = f.cache.accountSecrets(accountB)
        assertEquals("new account with the new route", accountB to routeNew, s.eoa to s.routePublicKeyArmor)
    }

    @Test
    fun aReadDuringAWriteWaitsForItsEnd() {
        val f = seeded()
        val seen = AtomicReference<BeamioChatPgpStore.Secrets>()
        var reader: Thread? = null
        // The group is already written and the legacy record is not.
        f.legacy.onceBeforeCommit {
            val t = inThread { seen.set(f.cache.accountSecrets(accountB)) }
            reader = t
            val end = System.nanoTime() + 10_000_000_000L
            while (t.state != Thread.State.WAITING && t.isAlive && System.nanoTime() < end) Thread.yield()
            assertNull("no answer while the write runs", seen.get())
        }
        assertTrue(f.cache.upsert(upsertBody(accountB, routeNew)))
        reader!!.join(10_000)
        assertEquals(accountB to routeNew, seen.get().eoa to seen.get().routePublicKeyArmor)
    }

    // ---- accounts ----

    @Test
    fun eachAccountReadsItsOwnGroup() {
        val f = seeded()
        assertEquals(routeA, f.cache.groupRoute(accountA))
        assertEquals("account B gets its own route", routeB, f.cache.groupRoute(accountB))
        assertEquals(routeA, f.cache.accountSecrets(accountA).routePublicKeyArmor)
        assertEquals("account B gets its own material", routeB, f.cache.accountSecrets(accountB).routePublicKeyArmor)
    }

    @Test
    fun aSwitchRefusesTheOldAccountAndServesTheNewOne() {
        val f = seeded()
        assertEquals(routeA, f.cache.calleeRoute(accountA))
        assertNull(f.cache.calleeRoute(accountB))
        assertTrue(f.cache.upsert(upsertBody(accountB, routeB)))
        assertNull("the old account is refused", f.cache.calleeRoute(accountA))
        assertEquals(routeB, f.cache.calleeRoute(accountB))
        assertNull("not the canonical form", f.cache.calleeRoute(accountB.replace("0x", "0X")))
        f.group(accountB).values["mailboxRoutePublicArmor"] = "not a key"
        f.cache.invalidate()
        assertNull("not a PGP public key", f.cache.calleeRoute(accountB))
    }

    @Test
    fun aSwitchDuringTheRouteReadIsRefused() {
        val f = seeded()
        f.group(accountA).onceAfterGet("mailboxRoutePublicArmor") { onOtherThread { f.cache.upsert(upsertBody(accountB, routeB)) } }
        assertNull("the account changed while its route was read", f.cache.calleeRoute(accountA))
    }

    @Test
    fun aSwitchAndAnInvalidateDuringTheRouteReadAreRefused() {
        val f = seeded()
        f.group(accountA).onceAfterGet("mailboxRoutePublicArmor") {
            f.legacy.values["recipientEoaWeb"] = accountB
            onOtherThread { f.cache.invalidate() }
        }
        assertNull("the second account check reads the current account", f.cache.calleeRoute(accountA))
    }

    // ---- private key ----

    @Test
    fun aPrivateKeyIsReadFromTheFileEachTimeAndIsInNoKeptValue() {
        val f = seeded()
        f.legacy.values["userPgpPrivateArmor"] = privateMarker
        assertEquals(privateMarker, f.cache.strictPrivateArmor())
        // What a read returns is what is kept, so the returned values show the whole content.
        fun kept() = listOf(
            f.cache.secrets(), f.cache.siNodes(), f.cache.mailboxIp(), f.cache.legacyRoute(),
            f.cache.accountSecrets(accountA), f.cache.groupRoute(accountA), f.cache.calleeRoute(accountA),
        ).toString()
        assertFalse(kept().contains(privateMarker))
        assertTrue(f.cache.save(f.cache.secrets()))
        assertFalse(kept().contains(privateMarker))
        f.legacy.values["userPgpPrivateArmor"] = "$privateMarker-2"
        assertEquals("the current file content", "$privateMarker-2", f.cache.strictPrivateArmor())
        f.legacy.values.remove("userPgpPrivateArmor")
        assertEquals("read and absent", "", f.cache.strictPrivateArmor())
    }

    @Test
    fun theStrictPrivateReadOpensTheFileOnce() {
        val f = seeded()
        repeat(20) { assertEquals("", f.cache.strictPrivateArmor()) }
        f.cache.mailboxIp()
        assertEquals("the file is shared with the other reads", 1, f.opens.get())
        f.legacy.values["userPgpPrivateArmor"] = privateMarker
        assertEquals("an absent key is not remembered", privateMarker, f.cache.strictPrivateArmor())
        f.cache.invalidate()
        assertEquals(privateMarker, f.cache.strictPrivateArmor())
        assertEquals("an invalidate opens it again", 2, f.opens.get())
    }

    @Test
    fun theStrictPrivateReadIsUnknownWhenTheFileDoesNotOpenOrRead() {
        val f = seeded()
        f.broken.add(LEGACY)
        assertNull(f.cache.strictPrivateArmor())
        f.cache.mailboxIp()
        assertNull("the plain fallback does not answer", f.cache.strictPrivateArmor())
        f.broken.clear()
        assertEquals("a failure is not remembered", "", f.cache.strictPrivateArmor())
        val opens = f.opens.get()
        f.legacy.readError = IllegalStateException("synthetic read failure")
        assertNull("a value that does not decrypt is unknown, not absent", f.cache.strictPrivateArmor())
        assertEquals("", f.cache.strictPrivateArmor())
        assertEquals("the failed file is opened again", opens + 1, f.opens.get())
    }

    // ---- invalidate ----

    @Test
    fun anInvalidateReadsTheFilesAgain() {
        val f = seeded()
        f.cache.mailboxIp()
        f.legacy.values["mailboxIp"] = "10.0.0.4"
        assertEquals("kept until it is dropped", "10.0.0.9", f.cache.mailboxIp())
        f.cache.invalidate()
        assertEquals("10.0.0.4", f.cache.mailboxIp())
        assertEquals("the file was opened again", 2, f.opens.get())
    }

    @Test
    fun theIdentityClearDropsTheKeptMaterialBeforeItActs() {
        val module = File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText(Charsets.UTF_8)
        val body = module.substringAfter("private fun clearIdentity(").substringBefore("private fun finishClearIdentity(")
        val drop = body.indexOf("\n            BeamioChatPgpStore.invalidateCache()\n")
        val act = body.indexOf("clearer.clear()")
        assertTrue("the clear drops the kept material", drop >= 0)
        assertTrue("before it acts", act > drop)
    }

    private companion object {
        const val LEGACY = "beamio_chat_pgp_v1"
        const val PLAIN = "beamio_chat_pgp_plain_v1"
    }
}
