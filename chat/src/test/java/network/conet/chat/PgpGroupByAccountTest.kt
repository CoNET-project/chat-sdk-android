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
 * account is not copied by any read path (the copy helper stays unreferenced; see OldSlotReadsByAccountTest); an unlabelled legacy record is not read; an upsert without an account is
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
        override fun getAll(): Map<String, *> = values.toMap()
        override fun getString(key: String?, defValue: String?): String? = values[key] ?: defValue
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? = defValues
        override fun getInt(key: String?, defValue: Int): Int = defValue
        override fun getLong(key: String?, defValue: Long): Long = defValue
        override fun getFloat(key: String?, defValue: Float): Float = defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = defValue
        override fun contains(key: String?): Boolean = values.containsKey(key)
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

    @Test
    fun aLabelledLegacyRecordIsCopiedIntoItsOwnersGroupOnceAndKept() {
        val legacy = FakePrefs(mutableMapOf("recipientEoa" to accountA, publicKeyKey to legacyPub, routeKey to legacyRoute))
        val groupA = FakePrefs()
        assertTrue(BeamioChatPgpStore.copyLegacyIntoGroup(legacy, groupA, accountA))
        assertEquals("the legacy public key is copied into A's group", legacyPub, groupA.values[publicKeyKey])
        assertEquals("the legacy route is copied into A's group", legacyRoute, groupA.values[routeKey])
        assertEquals("the legacy public key is kept", legacyPub, legacy.values[publicKeyKey])
        assertEquals("the legacy route is kept", legacyRoute, legacy.values[routeKey])
        legacy.values[publicKeyKey] = "CHANGED-AFTER-COPY"
        assertFalse("the copy is made once", BeamioChatPgpStore.copyLegacyIntoGroup(legacy, groupA, accountA))
        assertEquals("the group keeps the copied key", legacyPub, groupA.values[publicKeyKey])
    }

    @Test
    fun aGroupThatAlreadyHoldsAPublicKeyIsNotOverwrittenByTheLegacyCopy() {
        val legacy = FakePrefs(mutableMapOf("recipientEoa" to accountA, publicKeyKey to legacyPub))
        val groupA = FakePrefs(mutableMapOf(publicKeyKey to pubA))
        BeamioChatPgpStore.copyLegacyIntoGroup(legacy, groupA, accountA)
        assertEquals("the key the group already holds is kept", pubA, groupA.values[publicKeyKey])
    }

    @Test
    fun anUnlabelledLegacyRecordIsNotReadAndAnotherAccountsRecordIsNotCopied() {
        val unlabelled = FakePrefs(mutableMapOf(publicKeyKey to legacyPub, routeKey to legacyRoute))
        val groupA = FakePrefs()
        assertFalse("an unlabelled record is not read", BeamioChatPgpStore.copyLegacyIntoGroup(unlabelled, groupA, accountA))
        assertFalse("nothing is written to A's group", groupA.values.containsKey(publicKeyKey))

        val labelledForA = FakePrefs(mutableMapOf("recipientEoa" to accountA, publicKeyKey to legacyPub))
        val groupB = FakePrefs()
        assertFalse("A's record is not copied into B's group", BeamioChatPgpStore.copyLegacyIntoGroup(labelledForA, groupB, accountB))
        assertFalse("nothing is written to B's group", groupB.values.containsKey(publicKeyKey))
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
