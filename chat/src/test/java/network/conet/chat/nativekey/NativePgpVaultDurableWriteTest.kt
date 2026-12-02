package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.IOException

/**
 * 0.2.34 durable writes. A pending key is written record, read back, marker, then metadata (the metadata is the last step, and a submission needs it).
 * A crash at any write leaves only: no record (NoKey), a record without its marker (marker_missing, no metadata), a ready key without metadata (an
 * orphan that is never submitted), or a complete key with its metadata. The directory is synced after a rename (write) and after a removal (delete),
 * so a completed write or erase survives a power loss.
 */
class NativePgpVaultDurableWriteTest {
    private val account = "0x" + "ab".repeat(20)

    /** A file store that stops at its [crashAtWrite]-th write, as a process killed there would: that write and everything after it fails. */
    private class CrashingFiles(private val inner: VaultFiles, private val crashAtWrite: Int) : VaultFiles {
        var writes = 0
        var crashed = false
        val writeLog = mutableListOf<String>()

        override fun read(name: String): ByteArray? = inner.read(name)

        override fun write(name: String, bytes: ByteArray) {
            if (crashed || writes == crashAtWrite) {
                crashed = true
                throw IOException("crash")
            }
            writes++
            writeLog += name
            inner.write(name, bytes)
        }

        override fun delete(name: String) {
            if (crashed) throw IOException("crash")
            inner.delete(name)
        }

        override fun exists(name: String): Boolean = inner.exists(name)

        override fun rename(from: String, to: String) {
            if (crashed) throw IOException("crash")
            inner.rename(from, to)
        }

        override fun names(): List<String> = inner.names()
    }

    @Test
    fun aPendingKeyIsWrittenRecordThenMarkerThenMetadata() {
        val files = NativeTestFiles()
        val crashing = CrashingFiles(files, crashAtWrite = Int.MAX_VALUE)
        val dev = PgpRestoreDevice("d", account, NativeTestWrap(), crashing)
        val key = RecKeys.generate(account)
        assertEquals(NativePgpVault.Put.OK, dev.pending.put(account, key.privateArmor, ""))
        dev.writePendingMeta(PendingMeta("idem", 0L, "first"))
        assertEquals(
            "the order is record, marker, metadata",
            listOf(NativePgpVault.recName(account, NativePgpVault.Slot.PENDING), NativePgpVault.markName(account, NativePgpVault.Slot.PENDING), NativePgpVault.pendingMetaName(account)),
            crashing.writeLog,
        )
    }

    @Test
    fun aCrashAtAnyWriteLeavesOnlyTheAllowedStates() {
        for (crashAt in 0..3) {
            val files = NativeTestFiles()
            val wrap = NativeTestWrap()
            val crashing = CrashingFiles(files, crashAt)
            val dev = PgpRestoreDevice("d", account, wrap, crashing)
            val key = RecKeys.generate(account)
            try {
                check(dev.pending.put(account, key.privateArmor, "") == NativePgpVault.Put.OK)
                dev.writePendingMeta(PendingMeta("idem", 0L, "first"))
            } catch (_: Exception) {
                // The process is gone at the crash; the rest is what a restart reads from the files.
            }
            val restarted = PgpRestoreDevice("d", account, wrap, files)
            val state = restarted.pending.state()
            val meta = restarted.pendingMeta()
            val label = "crash at write $crashAt"
            when (state) {
                is NativePgpVault.State.NoKey -> assertNull("$label: no record, no metadata", meta)
                is NativePgpVault.State.Locked -> {
                    assertEquals("$label: a record without its marker", "marker_missing", state.reason)
                    assertNull("$label: no metadata before the marker", meta)
                }
                is NativePgpVault.State.Ready -> {
                    // A ready key without metadata is an orphan: it is never submitted (a submission needs the metadata written first).
                    assertTrue("$label: a ready key opens", restarted.pending.identity() != null)
                }
            }
            if (meta != null) assertTrue("$label: metadata only with a ready key", state is NativePgpVault.State.Ready)
        }
    }

    @Test
    fun aWriteSyncsTheDirectoryAfterTheRename() {
        val dir = createTempDir("vault-sync-write")
        try {
            val seen = mutableListOf<String>()
            val files = AndroidVaultFiles(dir) { d -> seen += "sync:${File(d, "x.rec").exists()}:${File(d, "x.rec.tmp").exists()}" }
            files.write("x.rec", byteArrayOf(1, 2, 3))
            assertEquals("the directory is synced once the file is in place and the temporary file is gone", listOf("sync:true:false"), seen)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun aDeleteSyncsTheDirectoryAfterTheRemoval() {
        val dir = createTempDir("vault-sync-delete")
        try {
            val seen = mutableListOf<String>()
            val files = AndroidVaultFiles(dir) { d -> seen += "sync:${File(d, "x.rec").exists()}" }
            files.write("x.rec", byteArrayOf(1))
            seen.clear()
            files.delete("x.rec")
            assertEquals("the directory is synced after the removal", listOf("sync:false"), seen)
        } finally {
            dir.deleteRecursively()
        }
    }
}
