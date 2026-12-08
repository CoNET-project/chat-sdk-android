package network.conet.chat.nativekey

import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider
import java.io.ByteArrayInputStream
import java.security.MessageDigest

/**
 * The encryption subkey of an armor, under the two rules of the chain judgement.
 *
 *  - [selectable] (the encryption field, the sender's choice): among several subkeys, the one created newest that is not revoked, not expired, carries an
 *    encryption key flag and whose newest binding signature verifies against the primary key. Ties give no key.
 *  - [pinnedChoice] (the same-pin pass): as [selectable], but the binding of every subkey must verify (a sibling binding that fails denies the choice);
 *    a revoked or expired encryption-capable subkey is still skipped, and the choice needs one usable encryption subkey.
 *  - [sole] (the first-contact exception): the armor holds exactly one subkey, and that subkey is a valid encryption subkey. A primary-only key, or a
 *    key with several subkeys, is denied.
 *
 * A binding signature is checked against the primary key by BouncyCastle, and by the explicit digest-prefix and MPI checks of the signature packet.
 */
internal object EncryptionSubkey {
    internal class Selected(val fingerprint: String, val keyId: String)

    /**
     * The public-key algorithm IDs this side verifies in a binding signature: EdDSA legacy (22) only, the primary the SDK generates. RSA, DSA,
     * ECDSA, ElGamal and any other ID, registered or experimental, is a failed verification (deny). No unconfirmed result for a binding signature.
     */
    private val SIGNATURE_ALGORITHMS = setOf(22)

    /** The IDs of the OpenPGP registry (RFC 4880, RFC 9580). An ID outside it, and outside the experimental range 100 to 110, cannot be parsed. */
    private val REGISTERED_ALGORITHMS = setOf(1, 2, 3, 16, 17, 18, 19, 20, 21, 22, 25, 26, 27, 28)

    /** The hash IDs this side verifies a binding signature with: SHA-256, SHA-384 and SHA-512. */
    private val SHA2 = setOf(8, 9, 10)

    /** The shortest primary key body this side reads. A shorter body is denied before the parser reads the keys. */
    private const val PRIMARY_BODY_MIN = 16

    /**
     * The OID of Curve25519 (1.3.6.1.4.1.3029.1.5.1, the legacy ECDH form the SDK creates): the only encryption-subkey curve this side verifies. Any
     * other curve, NIST P-256 included, is denied with reason subkey_curve even when its algorithm ID is ECDH (18).
     */
    private val CURVE25519_OID = byteArrayOf(0x2B, 0x06, 0x01, 0x04, 0x01, 0x97.toByte(), 0x55, 0x01, 0x05, 0x01)

    /** How an armor reads for the judgement. */
    internal sealed class Reading {
        /** The encryption subkey is known and its binding signature verifies. */
        class Usable(val selected: Selected) : Reading()

        /**
         * No usable key: the armor cannot be parsed, has no or an ambiguous encryption subkey, or a binding signature fails verification (including an
         * algorithm, hash or OID this side does not support). A binding signature has two outcomes only: success or failure.
         */
        class Denied(val reason: String) : Reading()
    }

    /** The selectable subkey of the armor, or null when none is usable. */
    fun select(armor: String, nowMs: Long): Selected? = (selectable(armor, nowMs) as? Reading.Usable)?.selected

    fun selectable(armor: String, nowMs: Long): Reading = selectableBytes(armor.toByteArray(Charsets.UTF_8), nowMs)

    fun sole(armor: String, nowMs: Long): Reading = soleBytes(armor.toByteArray(Charsets.UTF_8), nowMs)

    /** The same selection over the ring bytes, armored or binary. */
    internal fun selectBytes(bytes: ByteArray, nowMs: Long): Selected? = (selectableBytes(bytes, nowMs) as? Reading.Usable)?.selected

    /** The choice for a pinned contact: as [selectable], but a revoked, expired or non-verifying encryption-capable subkey denies it. */
    fun pinnedChoice(armor: String, nowMs: Long): Reading = pinnedChoiceBytes(armor.toByteArray(Charsets.UTF_8), nowMs)

    internal fun selectableBytes(bytes: ByteArray, nowMs: Long): Reading = readWith(bytes, nowMs) { r, t -> among(r, t, strict = false) }

    internal fun pinnedChoiceBytes(bytes: ByteArray, nowMs: Long): Reading = readWith(bytes, nowMs) { r, t -> among(r, t, strict = true) }

    internal fun soleBytes(bytes: ByteArray, nowMs: Long): Reading = readWith(bytes, nowMs, ::exactlyOne)

    /** The byte ranges of one binding signature that the binding check covers: the signed part, the digest prefix and the MPIs. */
    internal class BindingSegments(val signed: IntRange, val prefix: IntRange, val mpi: IntRange)

    /** The segments of each subkey binding signature of the ring bytes (binary). The unhashed area is not in any segment. */
    internal fun bindingSegments(bytes: ByteArray): List<BindingSegments> {
        val out = ArrayList<BindingSegments>()
        for (sub in parseRaw(bytes).subs) {
            for (sig in sub.bindings) {
                val f = sigFields(sig.body) ?: continue
                val at = sig.bodyAt
                out.add(
                    BindingSegments(
                        signed = at until at + f.hashedEnd,
                        prefix = (at + f.prefixAt) until (at + f.prefixAt + 2),
                        mpi = (at + f.prefixAt + 2) until (at + sig.body.size),
                    ),
                )
            }
        }
        return out
    }

    /** The byte offset of the primary key packet body in the ring bytes (binary), for tests that alter the key version. */
    internal fun primaryBodyStart(bytes: ByteArray): Int = packetAt(bytes, 0).bodyAt

    private class Ring(val master: PGPPublicKey, val subs: List<PGPPublicKey>, val raw: RawRing)

    private fun readWith(bytes: ByteArray, nowMs: Long, rule: (Ring, Long) -> Reading): Reading {
        return try {
            val binary = PGPUtil.getDecoderStream(ByteArrayInputStream(bytes)).use { it.readBytes() }
            if (shortPrimaryBody(binary)) return Reading.Denied("primary_body")
            val keys = PGPPublicKeyRing(ByteArrayInputStream(binary), BcKeyFingerprintCalculator()).publicKeys.asSequence().toList()
            val master = keys.firstOrNull { it.isMasterKey } ?: return Reading.Denied("no_primary")
            val subs = keys.filter { !it.isMasterKey }
            val raw = parseRaw(binary)
            algorithmOfBindings(raw)?.let { return it }
            if (raw.subs.size != subs.size) return Reading.Denied("layout")
            rule(Ring(master, subs, raw), nowMs)
        } catch (_: Exception) {
            Reading.Denied("unparseable")
        }
    }

    /**
     * The choice among the subkeys. With [strict] (the pinned path) every subkey's binding must verify: a binding that does not, or cannot be
     * verified, denies the choice, and so does a subkey without one. A revoked or expired encryption-capable subkey is skipped in both modes; only the
     * encryption-capable subkeys decide expiry and revocation, and at least one usable one is enough. In both modes every subkey must be ECDH (18): a
     * signing subkey, or any other algorithm, denies the choice and is not skipped.
     */
    private fun among(r: Ring, nowMs: Long, strict: Boolean): Reading {
        if (r.master.version != 4) return Reading.Denied("primary_version")
        if (r.subs.isEmpty()) return Reading.Denied("primary_only")
        if (strict) {
            // Every binding must verify: any failure denies the choice, whatever the order of the subkeys.
            for (i in r.subs.indices) {
                val rd = binding(r, i)
                if (rd !is Reading.Usable) return rd
            }
        }
        val usable = ArrayList<Pair<PGPPublicKey, Selected>>()
        for ((i, sub) in r.subs.withIndex()) {
            if (sub.algorithm != 18) return Reading.Denied("subkey_algorithm") // every subkey is the SDK's ECDH (18); a signing subkey denies too
            if (!curve25519Subkey(r.raw.subs[i].body)) return Reading.Denied("subkey_curve") // ECDH on another curve (P-256 and the rest) denies too
            if (!sub.isEncryptionKey || !encryptionFlag(sub)) continue
            if (sub.isRevoked || expired(sub, nowMs)) continue
            when (val rd = binding(r, i)) {
                is Reading.Denied -> continue
                is Reading.Usable -> usable.add(sub to rd.selected)
            }
        }
        val newest = usable.maxOfOrNull { it.first.creationTime.time } ?: return Reading.Denied("no_encryption_subkey")
        val top = usable.filter { it.first.creationTime.time == newest }
        return if (top.size == 1) Reading.Usable(top[0].second) else Reading.Denied("ambiguous_newest")
    }

    private fun exactlyOne(r: Ring, nowMs: Long): Reading {
        if (r.master.version != 4) return Reading.Denied("primary_version")
        if (r.subs.isEmpty()) return Reading.Denied("primary_only")
        if (r.subs.size > 1) return Reading.Denied("multiple_subkeys")
        val sub = r.subs[0]
        if (sub.version != 4) return Reading.Denied("subkey_version")
        if (sub.isRevoked) return Reading.Denied("revoked")
        if (expired(sub, nowMs)) return Reading.Denied("expired")
        if (newestBinding(sub) == null) return Reading.Denied("no_binding")
        if (!encryptionFlag(sub)) return Reading.Denied("not_encryption")
        return binding(r, 0)
    }

    /**
     * The newest binding signature of subkey [i], checked against the primary key. The raw packet is the one BouncyCastle chose (same trailer). Its
     * digest prefix is compared with the digest computed over the two key bodies and the signed part; its MPIs must be in canonical form. Only then
     * does the signature math run.
     */
    private fun binding(r: Ring, i: Int): Reading {
        val sub = r.subs[i]
        if (sub.algorithm != 18) return Reading.Denied("subkey_algorithm") // only the SDK's ECDH (18) encryption subkey
        if (!curve25519Subkey(r.raw.subs[i].body)) return Reading.Denied("subkey_curve") // and only on Curve25519, checked before the binding
        val b = newestBinding(sub) ?: return Reading.Denied("no_binding")
        if (r.master.algorithm !in SIGNATURE_ALGORITHMS) return Reading.Denied("key_algorithm")
        val rawSub = r.raw.subs[i]
        val raw = rawSub.bindings.firstOrNull { sig ->
            sigFields(sig.body)?.trailer?.contentEquals(b.signatureTrailer) == true
        } ?: return Reading.Denied("binding_layout")
        val f = sigFields(raw.body) ?: return Reading.Denied("binding_version")
        if (f.pubAlg != r.master.algorithm) return Reading.Denied("binding_algorithm")
        if (f.hashAlg !in SHA2) return Reading.Denied("binding_hash")
        val digest = bindingDigest(f.hashAlg, r.raw.masterBody, rawSub.body, f.trailer) ?: return Reading.Denied("binding_hash")
        if (digest[0] != raw.body[f.prefixAt] || digest[1] != raw.body[f.prefixAt + 1]) return Reading.Denied("binding_prefix")
        if (!mpisCanonical(raw.body, f.prefixAt + 2, mpiCount(r.master.algorithm))) return Reading.Denied("binding_mpi")
        val ok = try {
            b.init(BcPGPContentVerifierBuilderProvider(), r.master)
            b.verifyCertification(r.master, sub)
        } catch (_: Exception) {
            false
        }
        return if (ok) {
            Reading.Usable(Selected(hex(sub.fingerprint), "%016X".format(sub.keyID)))
        } else {
            Reading.Denied("binding_signature")
        }
    }

    /**
     * The first binding signature by a public-key algorithm this side does not verify, before the parser is asked to read the keys: an ID the
     * registry knows (or the experimental range) and any other ID are both a failed verification (deny). Null when all are supported.
     */
    private fun algorithmOfBindings(raw: RawRing): Reading? {
        for (sub in raw.subs) {
            for (sig in sub.bindings) {
                val alg = sigFields(sig.body)?.pubAlg ?: continue
                if (alg in SIGNATURE_ALGORITHMS) continue
                return if (alg in REGISTERED_ALGORITHMS || alg in 100..110) {
                    Reading.Denied("sig_algorithm")
                } else {
                    Reading.Denied("unknown_algorithm")
                }
            }
        }
        return null
    }

    private fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

    /** The v4 binding digest: 0x99 and the primary key body, 0x99 and the subkey body, then the signature trailer. Null for a hash not implemented here. */
    private fun bindingDigest(hashAlg: Int, primary: ByteArray, sub: ByteArray, trailer: ByteArray): ByteArray? {
        val name = when (hashAlg) {
            8 -> "SHA-256"
            9 -> "SHA-384"
            10 -> "SHA-512"
            else -> return null
        }
        val md = MessageDigest.getInstance(name)
        md.update(0x99.toByte())
        md.update(be16(primary.size))
        md.update(primary)
        md.update(0x99.toByte())
        md.update(be16(sub.size))
        md.update(sub)
        md.update(trailer)
        return md.digest()
    }

    /** The number of MPIs in a signature by [pubAlg]: EdDSA two (the only signature algorithm verified). Zero for any other. */
    private fun mpiCount(pubAlg: Int): Int = when (pubAlg) {
        22 -> 2
        else -> 0
    }

    /**
     * The [count] MPIs from [at] to the end of the body, each in canonical form: its bit count is the bit length of its value (no leading zero
     * byte), and its bytes are exactly the count of bits rounded up to bytes.
     */
    private fun mpisCanonical(body: ByteArray, at: Int, count: Int): Boolean {
        var p = at
        repeat(count) {
            if (p + 2 > body.size) return false
            val bits = u16(body, p)
            p += 2
            val n = (bits + 7) / 8
            if (bits == 0 || p + n > body.size) return false
            val top = body[p].toInt() and 0xff
            if (top == 0 || bits != (n - 1) * 8 + (32 - Integer.numberOfLeadingZeros(top))) return false
            p += n
        }
        return p == body.size
    }

    /**
     * True when the subkey packet body is a version 4 ECDH (18) key on [CURVE25519_OID]: version, creation time, algorithm, then the OID length and the
     * OID bytes. Any other body (another curve, another version, a short body) is false. Read from the raw packet, not from the parsed key.
     */
    private fun curve25519Subkey(body: ByteArray): Boolean {
        if (body.size < 7 + CURVE25519_OID.size) return false
        if ((body[0].toInt() and 0xff) != 4) return false
        if ((body[5].toInt() and 0xff) != 18) return false
        if ((body[6].toInt() and 0xff) != CURVE25519_OID.size) return false
        return body.copyOfRange(7, 7 + CURVE25519_OID.size).contentEquals(CURVE25519_OID)
    }

    /** True when the ring has a primary key body shorter than [PRIMARY_BODY_MIN]. No primary key gives false: the parser reports that case itself. */
    private fun shortPrimaryBody(binary: ByteArray): Boolean =
        runCatching { parseRaw(binary).masterBody.size < PRIMARY_BODY_MIN }.getOrDefault(false)

    private fun be16(n: Int): ByteArray = byteArrayOf((n shr 8).toByte(), n.toByte())

    private fun expired(k: PGPPublicKey, nowMs: Long): Boolean {
        val validSeconds = k.validSeconds
        return validSeconds > 0 && nowMs > k.creationTime.time + validSeconds * 1000L
    }

    /** The newest subkey binding signature of [k], or null when it has none. */
    private fun newestBinding(k: PGPPublicKey): PGPSignature? =
        k.getSignaturesOfType(PGPSignature.SUBKEY_BINDING).asSequence()
            .filterIsInstance<PGPSignature>()
            .maxByOrNull { it.creationTime.time }

    /** The key flags of the newest subkey binding signature carry an encryption use. A subkey with no binding signature has none. */
    private fun encryptionFlag(k: PGPPublicKey): Boolean {
        val binding = newestBinding(k) ?: return false
        val flags = binding.hashedSubPackets?.keyFlags ?: 0
        return flags and (KeyFlags.ENCRYPT_COMMS or KeyFlags.ENCRYPT_STORAGE) != 0
    }

    // ---- Raw packets: the signature bytes as they arrived, for the segment and digest checks. ----

    private class RawSig(val body: ByteArray, val bodyAt: Int)

    private class RawSub(val body: ByteArray) {
        val bindings = ArrayList<RawSig>()
    }

    private class RawRing(val masterBody: ByteArray, val subs: List<RawSub>)

    private class Packet(val tag: Int, val bodyAt: Int, val body: ByteArray, val next: Int)

    private fun parseRaw(bytes: ByteArray): RawRing {
        var master: ByteArray? = null
        val subs = ArrayList<RawSub>()
        var current: RawSub? = null
        var p = 0
        while (p < bytes.size) {
            val pk = packetAt(bytes, p)
            when (pk.tag) {
                6 -> {
                    check(master == null) { "two primary keys" }
                    master = pk.body
                    current = null
                }
                14 -> current = RawSub(pk.body).also { subs.add(it) }
                2 -> {
                    val c = current
                    if (c != null && pk.body.size > 1 && (pk.body[1].toInt() and 0xff) == 0x18) {
                        c.bindings.add(RawSig(pk.body, pk.bodyAt))
                    }
                }
                else -> current = null
            }
            p = pk.next
        }
        return RawRing(checkNotNull(master) { "no primary key" }, subs)
    }

    private fun packetAt(b: ByteArray, p: Int): Packet {
        val h = byteAt(b, p)
        check(h and 0x80 != 0) { "not a packet" }
        val tag: Int
        val len: Int
        val hdr: Int
        if (h and 0x40 != 0) {
            tag = h and 0x3f
            val l = byteAt(b, p + 1)
            when {
                l < 192 -> { len = l; hdr = 2 }
                l < 224 -> { len = ((l - 192) shl 8) + byteAt(b, p + 2) + 192; hdr = 3 }
                l == 255 -> { len = u32(b, p + 2); hdr = 6 }
                else -> error("partial body length")
            }
        } else {
            tag = (h shr 2) and 0x0f
            when (h and 0x03) {
                0 -> { len = byteAt(b, p + 1); hdr = 2 }
                1 -> { len = u16(b, p + 1); hdr = 3 }
                2 -> { len = u32(b, p + 1); hdr = 5 }
                else -> error("indeterminate length")
            }
        }
        val at = p + hdr
        check(len >= 0 && at + len <= b.size) { "truncated packet" }
        return Packet(tag, at, b.copyOfRange(at, at + len), at + len)
    }

    /** The fields of a version 4 signature body. The unhashed area is skipped and never read. Null for another version. */
    private class SigFields(val pubAlg: Int, val hashAlg: Int, val hashedEnd: Int, val trailer: ByteArray, val prefixAt: Int)

    private fun sigFields(body: ByteArray): SigFields? {
        if (body.size < 6 || byteAt(body, 0) != 4) return null
        val hashedEnd = 6 + u16(body, 4)
        check(hashedEnd + 2 <= body.size) { "hashed area" }
        val prefixAt = hashedEnd + 2 + u16(body, hashedEnd)
        check(prefixAt + 2 <= body.size) { "unhashed area" }
        val trailer = body.copyOfRange(0, hashedEnd) + byteArrayOf(0x04.toByte(), 0xFF.toByte()) + be32(hashedEnd)
        return SigFields(pubAlg = byteAt(body, 2), hashAlg = byteAt(body, 3), hashedEnd = hashedEnd, trailer = trailer, prefixAt = prefixAt)
    }

    private fun byteAt(b: ByteArray, i: Int): Int {
        check(i < b.size) { "short packet" }
        return b[i].toInt() and 0xff
    }

    private fun u16(b: ByteArray, i: Int): Int = (byteAt(b, i) shl 8) or byteAt(b, i + 1)

    private fun u32(b: ByteArray, i: Int): Int =
        (byteAt(b, i) shl 24) or (byteAt(b, i + 1) shl 16) or (byteAt(b, i + 2) shl 8) or byteAt(b, i + 3)

    private fun be32(n: Int): ByteArray = byteArrayOf((n shr 24).toByte(), (n shr 16).toByte(), (n shr 8).toByte(), n.toByte())
}
