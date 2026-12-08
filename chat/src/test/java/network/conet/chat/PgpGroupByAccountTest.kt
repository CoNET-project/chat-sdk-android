package network.conet.chat

import android.content.SharedPreferences
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The public key and the route are kept per account. Each account reads and writes only its own group; a legacy record labelled with an
 * account is not copied by any read path (the copy helper is removed; see OldSlotReadsByAccountTest); an upsert without an account is
 * refused; the init path adopts no public key, passphrase or route from the request. Synthetic data only.
 */
class PgpGroupByAccountTest {

    private val accountA = "0x1111111111111111111111111111111111111111"
    private val accountB = "0x2222222222222222222222222222222222222222"
    private val pubA = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nSYNTHETIC-A\n-----END PGP PUBLIC KEY BLOCK-----"
    private val pubB = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nSYNTHETIC-B\n-----END PGP PUBLIC KEY BLOCK-----"
    private val routeA = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nROUTE-A\n-----END PGP PUBLIC KEY BLOCK-----"
    private val routeB = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nROUTE-B\n-----END PGP PUBLIC KEY BLOCK-----"
    private val legacyPub = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nLEGACY\n-----END PGP PUBLIC KEY BLOCK-----"
    private val legacyRoute = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nLEGACY-ROUTE\n-----END PGP PUBLIC KEY BLOCK-----"

    private val publicKeyKey = "userPgpPublicArmor"
    private val routeKey = "mailboxRoutePublicArmor"

    /** Minimal in-memory preference store (string values only, as the store uses). */
    private class FakePrefs(val values: MutableMap<String, String> = mutableMapOf()) : SharedPreferences {
        /** How many times the store was opened for writing: a read path that writes shows up here. */
        var edits = 0
        override fun getAll(): Map<String, *> = values.toMap()
        override fun getString(key: String?, defValue: String?): String? = values[key] ?: defValue
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? = defValues
        override fun getInt(key: String?, defValue: Int): Int = defValue
        override fun getLong(key: String?, defValue: Long): Long = defValue
        override fun getFloat(key: String?, defValue: Float): Float = defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = defValue
        override fun contains(key: String?): Boolean = values.containsKey(key)
        override fun edit(): SharedPreferences.Editor {
            edits++
            return Editor()
        }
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
                for ((k, v) in pending) { if (v == null) values.remove(k) else values[k] = v }
                return true
            }
            override fun apply() { commit() }
        }
    }

    /** One fake group per account, standing in for the per-account group files. */
    private class Groups {
        val byAccount = HashMap<String, FakePrefs>()
        fun of(eoa: String): SharedPreferences = byAccount.getOrPut(eoa.lowercase()) { FakePrefs() }
    }

    private fun upsert(legacy: FakePrefs, groups: Groups, eoa: String, pub: String, route: String): Boolean =
        BeamioChatPgpStore.upsertInto(
            legacy,
            true,
            JSONObject().put("eoa", eoa).put("publicKeyArmor", pub).put("routePublicKeyArmor", route),
            groups::of,
        )

    @Test
    fun aThenBThenAKeepsEachAccountsPublicKeyAndRoute() {
        val legacy = FakePrefs()
        val groups = Groups()
        assertTrue(upsert(legacy, groups, accountA, pubA, routeA))
        assertTrue(upsert(legacy, groups, accountB, pubB, routeB))
        assertEquals("account A keeps its own public key after B is written", pubA, groups.of(accountA).getString(publicKeyKey, ""))
        assertEquals("account A keeps its own route after B is written", routeA, groups.of(accountA).getString(routeKey, ""))
        assertEquals("account B holds its own public key", pubB, groups.of(accountB).getString(publicKeyKey, ""))
        assertFalse("the legacy single slot never receives a public key", legacy.values.containsKey(publicKeyKey))
        assertFalse("the legacy single slot never receives a route", legacy.values.containsKey(routeKey))
    }

    /**
     * JVM call-point test with fake stores (no Robolectric): the account read of a labelled legacy record copies nothing. A's group gets no
     * edit and holds no key after the read, the legacy record is neither changed nor written, and the read returns no legacy key or route.
     */
    @Test
    fun theAccountReadOfALabelledLegacyRecordCopiesNothingAndWritesNothing() {
        val legacy = FakePrefs(mutableMapOf("recipientEoa" to accountA, publicKeyKey to legacyPub, routeKey to legacyRoute))
        val legacyBefore = LinkedHashMap(legacy.values)
        val groupA = FakePrefs()
        val secrets = BeamioChatPgpStore.accountSecretsFrom(legacy) { groupA }
        assertEquals("the legacy public key is not returned for A", "", secrets.publicKeyArmor)
        assertEquals("the legacy route is not returned for A", "", secrets.routePublicKeyArmor)
        assertTrue("A's group holds nothing after the read", groupA.values.isEmpty())
        assertEquals("A's group is not written by the read", 0, groupA.edits)
        assertEquals("the legacy record is unchanged by the read", legacyBefore, legacy.values)
        assertEquals("the legacy record is not written by the read", 0, legacy.edits)
    }

    /** Positive control for the same read: A's own group material is returned, and the labelled legacy material is not mixed in. */
    @Test
    fun theAccountReadReturnsOnlyTheAccountsOwnGroupMaterial() {
        val legacy = FakePrefs(mutableMapOf("recipientEoa" to accountA, publicKeyKey to legacyPub, routeKey to legacyRoute))
        val groupA = FakePrefs(mutableMapOf(publicKeyKey to pubA, routeKey to routeA))
        val secrets = BeamioChatPgpStore.accountSecretsFrom(legacy) { groupA }
        assertEquals("A's own public key is returned", pubA, secrets.publicKeyArmor)
        assertEquals("A's own route is returned", routeA, secrets.routePublicKeyArmor)
        assertEquals("the read writes nothing to A's group", 0, groupA.edits)
    }

    /** The route read writes nothing and returns only what the account's group holds. */
    @Test
    fun theRouteReadWritesNothingToTheGroup() {
        val empty = FakePrefs()
        assertEquals("an empty group gives an empty route", "", BeamioChatPgpStore.routeFromGroup(empty))
        assertEquals("the empty read writes nothing", 0, empty.edits)
        val withRoute = FakePrefs(mutableMapOf(routeKey to routeA))
        assertEquals("A's own route is returned", routeA, BeamioChatPgpStore.routeFromGroup(withRoute))
        assertEquals("the route read writes nothing", 0, withRoute.edits)
    }

    @Test
    fun anUpsertWithoutAnAccountIsRefusedAndWritesNothing() {
        val legacy = FakePrefs()
        val groups = Groups()
        assertFalse(BeamioChatPgpStore.upsertInto(legacy, true, JSONObject().put("publicKeyArmor", pubA), groups::of))
        assertTrue("no group is created for a missing account", groups.byAccount.isEmpty())
        assertFalse("the legacy record is not written", legacy.values.containsKey(publicKeyKey))
    }

    @Test
    fun eachAccountHasItsOwnGroupFile() {
        assertNotEquals(BeamioChatPgpStore.groupSuffix(accountA), BeamioChatPgpStore.groupSuffix(accountB))
        assertEquals(BeamioChatPgpStore.groupSuffix(accountA), BeamioChatPgpStore.groupSuffix(accountA.uppercase().replace("0X", "0x")))
    }

    /** The init path adopts no public key, passphrase or route from the request; restoring that adoption turns this red. */
    @Test
    fun theInitPathDoesNotAdoptTheRequestsPublicKeyPassphraseOrRoute() {
        val src = File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText(Charsets.UTF_8)
        assertFalse("request public key is not adopted", src.contains("s.pgpPublicKeyArmored = id.optString(\"pgpPublicKeyArmored\""))
        assertFalse("request passphrase is not adopted", src.contains("pgpPassphraseInInit = id.optString(\"pgpPassphrase\""))
        assertFalse("request route is not adopted", src.contains("s.ownRouteArmoredPublicKey = id.optString(\"ownRouteArmoredPublicKey\""))
    }
}
