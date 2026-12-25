package dev.plk.fido2key.core.transport

import dev.plk.fido2key.core.cbor.Cbor
import dev.plk.fido2key.core.cbor.asMap
import dev.plk.fido2key.core.cbor.bytes
import dev.plk.fido2key.core.key.Crypto
import java.nio.ByteBuffer
import java.security.PublicKey
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

// The cryptography of CTAP 2.2 section 11.5, "Hybrid transports". Checked against Chromium's device/fido/cable.

class NotAPasskeyCode(message: String) : Exception(message)

/** The contents of the QR code that a browser shows for "use a phone": its public key and a one-time secret. */
class HybridQr private constructor(internal val peer: PublicKey, internal val secret: ByteArray) {
    companion object {
        private const val PREFIX = "FIDO:/"

        fun parse(text: String): HybridQr {
            if (!text.startsWith(PREFIX, ignoreCase = true)) throw NotAPasskeyCode("That isn't a passkey QR code. Scan the one your browser shows for signing in with a phone.")
            val (peer, secret, kind) = try {
                val m = Cbor.decode(digitsToBytes(text.substring(PREFIX.length))).asMap()
                Triple(Crypto.decodePoint(m.bytes(0L)), m.bytes(1L).also { require(it.size == 16) }, m[5L])
            } catch (e: Exception) {
                throw NotAPasskeyCode("This passkey QR code can't be read. Refresh the page and scan again.")
            }
            if (kind == "dcp" || kind == "dci") throw NotAPasskeyCode("This code asks for a digital ID document, not a passkey.")
            return HybridQr(peer, secret)
        }

        /** Every 7 bytes are a little-endian number written as 17 digits; a shorter last group uses fewer digits. */
        internal fun digitsToBytes(digits: String): ByteArray = digits.chunked(17).map { group ->
            require(group.all { it in '0'..'9' })
            val size = WIDTHS.indexOf(group.length).also { require(it > 0) }
            val n = group.toLong()
            require(n ushr (8 * size) == 0L)
            ByteArray(size) { (n ushr (8 * it)).toByte() }
        }.fold(ByteArray(0), ByteArray::plus)

        /** Digits needed for 0 to 7 bytes. */
        private val WIDTHS = listOf(0, 3, 5, 8, 10, 13, 15, 17)
    }

    internal fun tunnelId() = derive(TUNNEL_ID, ByteArray(0), 16)
    internal fun psk(advert: ByteArray) = derive(PSK, advert, 32)

    /** Encrypts [advert] for broadcast. Only the computer showing this code can recognise and read it. */
    internal fun sealAdvert(advert: ByteArray): ByteArray {
        val key = derive(ADVERT_KEY, ByteArray(0), 64)
        // One AES block, as the specification says; there is no room for a nonce.
        val block = Cipher.getInstance("AES/ECB/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, 0, 32, "AES")); doFinal(advert)
        }
        return block + Crypto.hmac(key.copyOfRange(32, 64), block).copyOf(4)
    }

    private fun derive(purpose: Int, salt: ByteArray, length: Int) =
        Crypto.hkdf(secret, salt.ifEmpty { ByteArray(32) }, byteArrayOf(purpose.toByte(), 0, 0, 0), length)
}

private const val ADVERT_KEY = 1
private const val TUNNEL_ID = 2
private const val PSK = 3

/** The 16 bytes whose reception proves that the computer is near the phone. */
internal fun newAdvert(routingId: ByteArray, tunnelServer: Int): ByteArray {
    require(routingId.size == 3)
    return byteArrayOf(0) + Crypto.randomBytes(10) + routingId + byteArrayOf(tunnelServer.toByte(), (tunnelServer shr 8).toByte())
}

/** The phone's side of the Noise KNpsk0 handshake with P-256, AES-256-GCM and SHA-256. */
internal object HybridHandshake {
    private const val POINT = 65

    /** Returns the reply for the computer and the encryption for everything after it. Throws if [message] isn't genuine. */
    fun respond(message: ByteArray, peer: PublicKey, psk: ByteArray): Pair<ByteArray, HybridCipher> {
        require(message.size == POINT + 16) { "Bad handshake length" }
        val theirPoint = message.copyOf(POINT)
        val theirs = Crypto.decodePoint(theirPoint)
        val mine = Crypto.ephemeralKey()
        val myPoint = Crypto.encodePoint(mine.public)

        val noise = Noise("Noise_KNpsk0_P256_AESGCM_SHA256")
        noise.mixHash(byteArrayOf(1))
        noise.mixHash(Crypto.encodePoint(peer))
        noise.mixKeyAndHash(psk)
        noise.mixHash(theirPoint)
        noise.mixKey(theirPoint)
        noise.open(message.copyOfRange(POINT, message.size))

        noise.mixHash(myPoint)
        noise.mixKey(myPoint)
        noise.mixKey(Crypto.ecdh(mine.private, theirs))
        noise.mixKey(Crypto.ecdh(mine.private, peer))
        val reply = myPoint + noise.seal()
        val (fromComputer, toComputer) = noise.split()
        return reply to HybridCipher(fromComputer, toComputer)
    }

    private class Noise(name: String) {
        private var chain = name.toByteArray().copyOf(32)
        private var hash = chain
        private var key = ByteArray(0)

        fun mixHash(data: ByteArray) { hash = Crypto.sha256(hash, data) }
        fun mixKey(input: ByteArray) { val o = expand(input, 64); chain = o.copyOf(32); key = o.copyOfRange(32, 64) }
        fun mixKeyAndHash(input: ByteArray) {
            val o = expand(input, 96)
            chain = o.copyOf(32)
            mixHash(o.copyOfRange(32, 64))
            key = o.copyOfRange(64, 96)
        }

        // Both handshake payloads are empty, and each is sealed under a key used only once, so the nonce stays 0.
        fun open(tag: ByteArray) { Crypto.open(key, ByteArray(12), hash, tag); mixHash(tag) }
        fun seal(): ByteArray = Crypto.seal(key, ByteArray(12), hash, ByteArray(0)).also(::mixHash)
        fun split() = expand(ByteArray(0), 64).let { it.copyOf(32) to it.copyOfRange(32, 64) }

        private fun expand(input: ByteArray, length: Int) = Crypto.hkdf(input, chain, ByteArray(0), length)
    }
}

/** Encrypts messages after the handshake, padded to a multiple of 32 bytes. Each direction counts its own messages. */
internal class HybridCipher(private val readKey: ByteArray, private val writeKey: ByteArray) {
    private var reads = 0
    private var writes = 0

    fun seal(message: ByteArray): ByteArray {
        val padded = message.copyOf((message.size / 32 + 1) * 32)
        padded[padded.size - 1] = (padded.size - message.size - 1).toByte()
        return Crypto.seal(writeKey, nonce(writes++), ByteArray(0), padded)
    }

    fun open(sealed: ByteArray): ByteArray {
        val padded = Crypto.open(readKey, nonce(reads++), ByteArray(0), sealed)
        val size = padded.size - 1 - (padded.last().toInt() and 0xFF)
        require(size >= 0) { "Bad padding" }
        return padded.copyOf(size)
    }

    private fun nonce(n: Int): ByteArray {
        check(n < 1 shl 24) { "Too many messages" }
        return ByteBuffer.allocate(12).putInt(8, n).array()
    }
}

private fun ByteArray.ifEmpty(other: () -> ByteArray) = if (isEmpty()) other() else this
