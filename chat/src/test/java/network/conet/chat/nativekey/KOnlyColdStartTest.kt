package network.conet.chat.nativekey

import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPLiteralDataGenerator
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyKeyEncryptionMethodGenerator
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import java.util.Date

class KOnlyColdStartTest {
    @Test fun importedAbsentKDecryptsAnInboundMessageAfterColdStart() {
        val w = FiWorld()
        val key = w.otherKey()
        check(w.k.write(w.account, PgpMigrationPolicy.WORKSPACE, key.identity.subkeyKeyId,
            key.publicArmor, key.privateArmor, 1L))
        w.failOnGenerate = true
        w.identity = { if (w.posts.isEmpty()) ChainIdentityRead.Absent else w.registeredOn(key.identity) }
        assertEquals("registered", w.coordinator().run().code)
        assertEquals(0, w.generated)
        assertEquals(key.identity.subkeyKeyId, w.activeIdentity()!!.subkeyKeyId)
        assertEquals("hello K", decrypt(key.publicArmor, NativePgpVault(w.wrap, w.files, w.account)))
    }

    @Test fun recoveredKIsUsableForAnInboundMessageAfterColdStart() {
        val account = "0x" + "ab".repeat(20)
        val key = RecKeys.generate(account)
        val files = NativeTestFiles()
        val wrap = NativeTestWrap()
        val k = AccountPgpK(MemoryAccountPgpKBackend())
        check(k.write(account, PgpMigrationPolicy.WORKSPACE, key.identity.subkeyKeyId, key.publicArmor, key.privateArmor, 1L))
        val chain = RecChain(registered = registeredOf(key, account), backup = "")
        assertEquals("keep_existing", AutoRecovery.recover(account, NativePgpVault(wrap, files, account), k, chain,
            null, { listOf("unused") }, 1L).expect.action)

        assertEquals("hello K", decrypt(key.publicArmor, NativePgpVault(wrap, files, account)))
    }

    private fun decrypt(publicArmor: String, cold: NativePgpVault): String? {
        val ring = PGPPublicKeyRing(PGPUtil.getDecoderStream(publicArmor.byteInputStream()), BcKeyFingerprintCalculator())
        val recipient = ring.publicKeys.asSequence().first { !it.isMasterKey && it.isEncryptionKey }
        val literal = ByteArrayOutputStream().also { out ->
            PGPLiteralDataGenerator().open(out, PGPLiteralData.UTF8, "", 7L, Date()).use { it.write("hello K".toByteArray()) }
        }.toByteArray()
        val armored = ByteArrayOutputStream()
        ArmoredOutputStream.builder().clearHeaders().build(armored).use { armor ->
            val encrypted = PGPEncryptedDataGenerator(BcPGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256)
                .setWithIntegrityPacket(true).setSecureRandom(SecureRandom()))
            encrypted.addMethod(BcPublicKeyKeyEncryptionMethodGenerator(recipient))
            encrypted.open(armor, literal.size.toLong()).use { it.write(literal) }
        }
        val stored = cold.armorForMove()!!
        val secret = try { NativePgp.parseSecret(String(stored, Charsets.UTF_8))!! } finally { stored.fill(0) }
        val result = NativePgp.decryptMessage(secret, "", armored.toString(Charsets.UTF_8.name()))
        assertEquals("ok", result.code)
        return result.value
    }
}
