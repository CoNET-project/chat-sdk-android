package network.conet.chat.nativekey

import org.junit.Assert.*
import org.junit.Test
import org.bouncycastle.bcpg.CompressionAlgorithmTags
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.openpgp.*
import org.bouncycastle.openpgp.operator.bc.*
import org.bouncycastle.bcpg.ArmoredOutputStream
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.security.SecureRandom
import java.util.Date

/** The old private key survives first registration and every interrupted durable step. */
class KAbsentImportTest {
    private fun world(): Pair<FiWorld, RecPgp> {
        val w = FiWorld()
        val old = w.otherKey()
        assertTrue(w.k.write(w.account, PgpMigrationPolicy.WORKSPACE, old.identity.subkeyKeyId,
            old.publicArmor, old.privateArmor, 1L))
        w.failOnGenerate = true
        w.identity = { if (w.posts.isEmpty()) ChainIdentityRead.Absent else w.registeredOn(old.identity) }
        return w to old
    }

    @Test fun validKImportsAndRegistersItsOriginalPrivateKey() {
        val (w, old) = world()
        assertEquals("registered", w.coordinator().run().code)
        assertEquals(0, w.generated)
        assertEquals(1, w.posts.size)
        assertEquals(old.privateArmor, w.k.read(w.account, PgpMigrationPolicy.WORKSPACE)!!.getString("privateKeyArmor"))
        val bytes = w.dev.active.armorForMove()!!
        assertEquals(old.privateArmor, String(bytes, Charsets.UTF_8))
        bytes.fill(0)
    }

    @Test fun unknownKReadRetriesWithoutPostOrGeneration() {
        val (w, old) = world()
        val k = AccountPgpK(object : AccountPgpKBackend by w.kBackend {
            override fun get(name: String): String? = throw java.io.IOException("temporary read failure")
        })
        val c = coordinatorWithK(w, k)
        assertTrue(c.run().code.startsWith("retry_later:"))
        assertTrue(w.posts.isEmpty())
        assertEquals(old.privateArmor, w.kBackend.items.values.single().let { org.json.JSONObject(it).getString("privateKeyArmor") })
    }

    @Test fun mismatchedKPublicMetadataIsRepairedAndOriginalKeyRegistered() {
        for (damage in listOf("public", "keyId")) {
            val (w, old) = world()
            val name = w.k.itemName(w.account, PgpMigrationPolicy.WORKSPACE)
            val original = w.kBackend.items[name]!!
            val item = org.json.JSONObject(original)
            val altered = when (damage) {
                "public" -> item.put("publicKeyArmor", w.otherKey().publicArmor)
                else -> item.put("keyId", "0000000000000000")
            }.toString()
            w.kBackend.items[name] = altered
            w.failOnGenerate = false
            w.identity = { if (w.posts.isEmpty()) ChainIdentityRead.Absent else w.registeredOn(w.pendingIdentity() ?: w.activeIdentity()) }
            assertEquals(damage, "registered", w.coordinator().run().code)
            assertEquals(0, w.generated)
            assertEquals(old.identity.subkeyKeyId, w.activeIdentity()!!.subkeyKeyId)
            assertEquals(old.identity.subkeyKeyId, w.k.read(w.account, PgpMigrationPolicy.WORKSPACE)!!.getString("keyId"))
        }
    }

    @Test fun repairedKDecryptsInboundAfterColdRestart() {
        val (w, old) = world()
        val name = w.k.itemName(w.account, PgpMigrationPolicy.WORKSPACE)
        w.kBackend.items[name] = org.json.JSONObject(w.kBackend.items[name]!!)
            .put("publicKeyArmor", w.otherKey().publicArmor).toString()
        assertEquals("registered", w.coordinator().run().code)
        assertEquals(0, w.generated)
        w.dev = PgpRestoreDevice("d", w.account, w.wrap, w.files)
        assertEquals("hello after restart", w.dev.active.decryptInbound(encryptTo(old.publicArmor, "hello after restart")).value)
    }

    private fun encryptTo(publicArmor: String, text: String): String {
        val ring = PGPPublicKeyRing(PGPUtil.getDecoderStream(publicArmor.byteInputStream()), BcKeyFingerprintCalculator())
        val key = ring.publicKeys.asSequence().first { !it.isMasterKey && it.isEncryptionKey }
        val literal = text.toByteArray(Charsets.UTF_8)
        val compressed = ByteArrayOutputStream()
        val generator = PGPCompressedDataGenerator(CompressionAlgorithmTags.ZLIB)
        val out: OutputStream = generator.open(compressed)
        PGPLiteralDataGenerator().open(out, PGPLiteralData.UTF8, "", literal.size.toLong(), Date()).use { it.write(literal) }
        generator.close()
        val armor = ByteArrayOutputStream()
        val armored = ArmoredOutputStream.builder().clearHeaders().build(armor)
        val random = SecureRandom()
        val encrypted = PGPEncryptedDataGenerator(BcPGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256)
            .setWithIntegrityPacket(true).setSecureRandom(random))
        encrypted.addMethod(BcPublicKeyKeyEncryptionMethodGenerator(key).setSecureRandom(random))
        encrypted.open(armored, compressed.size().toLong()).use { it.write(compressed.toByteArray()) }
        armored.close()
        return armor.toString(Charsets.UTF_8.name())
    }

    @Test fun finalChainReadBecomingPresentHandsOffToRecovery() {
        val (w, old) = world()
        val other = w.otherKey()
        var reads = 0
        w.identity = { if (++reads < 2) ChainIdentityRead.Absent else w.registeredOn(other.identity) }
        assertEquals("registered_elsewhere", w.coordinator().run().code)
        assertTrue(w.posts.isEmpty())
        assertEquals(old.identity.subkeyKeyId, w.pendingIdentity()!!.subkeyKeyId)
        assertTrue(w.dev.active.state() is NativePgpVault.State.NoKey)
    }

    @Test fun interruptedImportStepsConvergeAfterColdRestart() {
        val account = "0x" + "ab".repeat(20)
        val failures = listOf(NativePgpVault.recName(account, NativePgpVault.Slot.PENDING),
            NativePgpVault.markName(account, NativePgpVault.Slot.PENDING), NativePgpVault.pendingMetaName(account),
            "pgp.restore.registering.$account")
        for (name in failures) {
            val (w, key) = world()
            w.files.failWrite = name
            assertTrue(w.coordinator().run().code.startsWith("retry_later:"))
            assertTrue(w.posts.isEmpty())
            w.files.failWrite = null
            w.dev = PgpRestoreDevice("d", w.account, w.wrap, w.files)
            assertEquals("registered", w.coordinator().run().code)
            assertEquals(0, w.generated)
            assertEquals(key.identity.subkeyKeyId, w.activeIdentity()!!.subkeyKeyId)
        }
    }

    @Test fun postActivationAndMirrorInterruptionsResumeTheSameImportedKey() {
        for (failure in listOf("active", "mirror", "cleanup")) {
            val (w, key) = world()
            val originalK = w.k
            when (failure) {
                "active" -> w.files.failWrite = NativePgpVault.recName(w.account, NativePgpVault.Slot.ACTIVE)
                "mirror" -> {
                    var reads = 0
                    w.k = AccountPgpK(object : AccountPgpKBackend by w.kBackend {
                        override fun get(name: String): String? {
                            if (name == originalK.itemName(w.account, PgpMigrationPolicy.WORKSPACE) && ++reads >= 2)
                                throw java.io.IOException("mirror read unavailable")
                            return w.kBackend.get(name)
                        }
                    })
                }
                "cleanup" -> w.files.failDelete = NativePgpVault.pendingMetaName(w.account)
            }
            assertTrue(w.coordinator().run().code.startsWith("retry_later:"))
            assertEquals(1, w.posts.size)
            w.files.failWrite = null
            w.files.failDelete = null
            w.k = originalK
            w.dev = PgpRestoreDevice("d", w.account, w.wrap, w.files)
            assertEquals("registered", w.coordinator().run().code)
            assertEquals(1, w.posts.size)
            assertEquals(0, w.generated)
            assertEquals(key.identity.subkeyKeyId, w.activeIdentity()!!.subkeyKeyId)
        }
    }

    private fun coordinatorWithK(w: FiWorld, k: AccountPgpK) = FirstIdentityCoordinator(
        eoa = w.account, dev = w.dev, k = k, readKey = { w.keyRead }, readIdentity = { w.identity() },
        legacyKeyPresent = { false }, generate = { throw AssertionError("generated") },
        chooseRoute = { RouteChoice.Ok(w.route) }, eoaKey = { w.accountKey.copyOf() },
        bases = listOf("https://beamio.test"), poster = ChatRouteSubmit.Poster { _, _, _ ->
            throw AssertionError("POST") },
    )
}
