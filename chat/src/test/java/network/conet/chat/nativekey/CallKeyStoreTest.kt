package network.conet.chat.nativekey

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/** The SDK's contact pin file: format, versioning, the read of an unreadable file, the caps, and the clear. */
class CallKeyStoreTest {
    private val eoa = "0x" + "22".repeat(20)
    private lateinit var dir: File

    @Before fun setUp() {
        dir = Files.createTempDirectory("callkeys-store").toFile()
    }

    private fun store() = CallKeyStore(dir)
    private fun pin(n: Int) = CallKeyStore.Pin("openpgp:" + "%040x".format(n), "", "", 224422L, n.toLong(), "first_contact", null)

    @Test fun roundTripKeepsPinsAndNotes() {
        val acc = CallKeyStore.Account(eoa)
        acc.pin("0x" + "ab".repeat(20), pin(7))
        assertTrue(acc.addNote(JSONObject().put("sendId", "keyjudge:c:s").put("body", "{}")))
        assertTrue(store().write(acc, 1000L))
        val back = (store().read(eoa) as CallKeyStore.Read.Ok).account
        assertEquals(pin(7).fp, back.contacts["0x" + "ab".repeat(20)]!!.fp)
        assertEquals(listOf("keyjudge:c:s"), back.notes.map { it.getString("sendId") })
    }

    @Test fun missingFileIsMissing() {
        assertTrue(store().read(eoa) is CallKeyStore.Read.Missing)
    }

    @Test fun corruptOrUnknownVersionIsUnreadable() {
        File(dir, eoa.lowercase() + ".json").writeText("{", Charsets.UTF_8)
        assertTrue(store().read(eoa) is CallKeyStore.Read.Unreadable)
        File(dir, eoa.lowercase() + ".json").writeText("""{"v":9,"eoa":"$eoa","contacts":{}}""", Charsets.UTF_8)
        assertTrue(store().read(eoa) is CallKeyStore.Read.Unreadable)
    }

    @Test fun writeOverUnreadableFileRenamesItToBadFirst() {
        File(dir, eoa.lowercase() + ".json").writeText("{", Charsets.UTF_8)
        assertTrue(store().write(CallKeyStore.Account(eoa), 5L))
        assertEquals("{", File(dir, eoa.lowercase() + ".json.bad").readText(Charsets.UTF_8))
        assertTrue(store().read(eoa) is CallKeyStore.Read.Ok)
    }

    @Test fun contactsAreCappedAndTheOldestIsDropped() {
        val acc = CallKeyStore.Account(eoa)
        for (i in 0..CallKeyStore.MAX_CONTACTS) acc.pin("0x" + "%040x".format(i + 1), pin(i))
        assertEquals(CallKeyStore.MAX_CONTACTS, acc.contacts.size)
        assertFalse(acc.contacts.containsKey("0x" + "%040x".format(1)))
        assertTrue(acc.contacts.containsKey("0x" + "%040x".format(CallKeyStore.MAX_CONTACTS + 1)))
    }

    @Test fun notesAreDedupedBySendIdAndCappedAtFifty() {
        val acc = CallKeyStore.Account(eoa)
        assertTrue(acc.addNote(JSONObject().put("sendId", "k1")))
        assertFalse(acc.addNote(JSONObject().put("sendId", "k1")))
        for (i in 2..(CallKeyStore.MAX_NOTES + 5)) assertTrue(acc.addNote(JSONObject().put("sendId", "k$i")))
        assertEquals(CallKeyStore.MAX_NOTES, acc.notes.size)
        assertEquals("k${CallKeyStore.MAX_NOTES + 5}", acc.notes.last().getString("sendId"))
        assertTrue(acc.removeNote("k${CallKeyStore.MAX_NOTES + 5}"))
        assertFalse(acc.removeNote("nope"))
    }

    @Test fun clearRemovesTheAccountFile() {
        assertTrue(store().write(CallKeyStore.Account(eoa), 1L))
        assertTrue(store().clear(eoa))
        assertTrue(store().read(eoa) is CallKeyStore.Read.Missing)
    }
}
