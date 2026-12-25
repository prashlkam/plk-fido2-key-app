package dev.plk.fido2key.core.key

import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.math.ec.FixedPointCombMultiplier
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPrivateKeySpec
import java.security.spec.ECPublicKeySpec
import java.text.Normalizer
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

fun ByteArray.wipe() = fill(0)
fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

/** Cost of turning the recovery passphrase into a key. */
data class KdfParams(val memoryKib: Int, val iterations: Int, val parallelism: Int) {
    fun isSane() = memoryKib in 8..262_144 && iterations in 1..16 && parallelism in 1..8

    companion object {
        val DEFAULT = KdfParams(memoryKib = 65_536, iterations = 3, parallelism = 1)
    }
}

internal object Crypto {
    val random = SecureRandom()
    private val curve = CustomNamedCurves.getByName("secp256r1")

    fun randomBytes(n: Int) = ByteArray(n).also(random::nextBytes)

    fun sha256(vararg parts: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").run { parts.forEach(::update); digest() }

    fun seal(key: ByteArray, nonce: ByteArray, aad: ByteArray, plain: ByteArray): ByteArray =
        gcm(Cipher.ENCRYPT_MODE, key, nonce, aad).doFinal(plain)

    fun open(key: ByteArray, nonce: ByteArray, aad: ByteArray, sealed: ByteArray): ByteArray =
        gcm(Cipher.DECRYPT_MODE, key, nonce, aad).doFinal(sealed)

    private fun gcm(mode: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray) =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            updateAAD(aad)
        }

    fun passphraseKey(passphrase: CharArray, salt: ByteArray, p: KdfParams): ByteArray {
        // Normalised so the same passphrase typed on another keyboard gives the same key.
        val bytes = Normalizer.normalize(String(passphrase), Normalizer.Form.NFKC).toByteArray(Charsets.UTF_8)
        try {
            val gen = Argon2BytesGenerator()
            gen.init(
                Argon2Parameters.Builder(Argon2Parameters.ARGON2_id).withVersion(Argon2Parameters.ARGON2_VERSION_13)
                    .withSalt(salt).withMemoryAsKB(p.memoryKib).withIterations(p.iterations).withParallelism(p.parallelism)
                    .build(),
            )
            return ByteArray(32).also { gen.generateBytes(bytes, it) }
        } finally {
            bytes.wipe()
        }
    }

    fun hkdf(secret: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        fun mac(key: ByteArray, vararg data: ByteArray) = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256")); data.forEach(::update); doFinal()
        }
        val prk = mac(salt, secret)
        var block = ByteArray(0)
        var out = ByteArray(0)
        var i = 1
        while (out.size < length) {
            block = mac(prk, block, info, byteArrayOf(i++.toByte()))
            out += block
        }
        prk.wipe()
        return out.copyOf(length)
    }

    /** The passkey for one site, derived from the master secret; nothing per-site needs separate secret storage. */
    fun privateScalar(master: ByteArray, credentialId: ByteArray, rpId: String): BigInteger {
        val okm = hkdf(master, credentialId, "plk-fido2/es256/v1/$rpId".toByteArray(Charsets.UTF_8), 48)
        // 384 bits reduced mod (n-1) has negligible bias.
        return BigInteger(1, okm).mod(curve.n - BigInteger.ONE).add(BigInteger.ONE).also { okm.wipe() }
    }

    /** x and y, 32 bytes each. */
    fun publicPoint(scalar: BigInteger): Pair<ByteArray, ByteArray> {
        val p = FixedPointCombMultiplier().multiply(curve.g, scalar).normalize()
        return p.affineXCoord.encoded to p.affineYCoord.encoded
    }

    private val p256: ECParameterSpec by lazy {
        AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }.getParameterSpec(ECParameterSpec::class.java)
    }

    fun ephemeralKey(): KeyPair = KeyPairGenerator.getInstance("EC").run { initialize(p256, random); generateKeyPair() }

    /** Uncompressed X9.62, 65 bytes. */
    fun encodePoint(key: PublicKey): ByteArray =
        (key as ECPublicKey).w.let { curve.curve.createPoint(it.affineX, it.affineY).getEncoded(false) }

    /** Accepts both X9.62 forms and rejects anything that isn't a point on the curve. */
    fun decodePoint(bytes: ByteArray): PublicKey {
        require(bytes.size == 33 || bytes.size == 65) { "Not a P-256 point" }
        val p = curve.curve.decodePoint(bytes).normalize()
        val w = ECPoint(p.affineXCoord.toBigInteger(), p.affineYCoord.toBigInteger())
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(w, p256))
    }

    fun ecdh(mine: PrivateKey, theirs: PublicKey): ByteArray =
        KeyAgreement.getInstance("ECDH").run { init(mine); doPhase(theirs, true); generateSecret() }

    fun hmac(key: ByteArray, data: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(key, "HmacSHA256")); doFinal(data) }

    fun sign(scalar: BigInteger, vararg data: ByteArray): ByteArray {
        val key = KeyFactory.getInstance("EC").generatePrivate(ECPrivateKeySpec(scalar, p256))
        return Signature.getInstance("SHA256withECDSA").run { initSign(key); data.forEach(::update); sign() }
    }
}
