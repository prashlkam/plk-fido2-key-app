package dev.plk.fido2key.core.key

import dev.plk.fido2key.core.cbor.Cbor
import dev.plk.fido2key.core.cbor.CborException
import dev.plk.fido2key.core.cbor.asMap
import dev.plk.fido2key.core.cbor.bytes
import dev.plk.fido2key.core.cbor.long
import dev.plk.fido2key.core.cbor.text
import java.nio.ByteBuffer
import java.security.GeneralSecurityException

/** The key file is corrupt, was changed, or doesn't match its checksum. */
class DamagedKeyException(message: String, cause: Throwable? = null) : Exception(message, cause)
class WrongPassphraseException : Exception("Wrong passphrase")

/** The data key wrapped by this phone's Android Keystore key. Useless on any other phone. */
class DeviceSlot(val alias: String, val iv: ByteArray, val wrapped: ByteArray)

/** Passkey for one account on one site. Its private key is derived, so it isn't stored here. */
data class Credential(
    val id: ByteArray,
    val rpId: String,
    val rpName: String?,
    val userId: ByteArray,
    val userName: String?,
    val displayName: String?,
    val discoverable: Boolean,
    val createdAt: Long,
    /** Image generation that first held this passkey; tells whether a given backup includes it. */
    val generation: Long,
) {
    override fun equals(other: Any?) = other is Credential && id.contentEquals(other.id)
    override fun hashCode() = id.contentHashCode()
}

/** The decrypted part of the key file. Call [wipe] as soon as it is no longer needed. */
class Payload(val master: ByteArray, val credentials: MutableList<Credential>) {
    fun wipe() { master.wipe(); credentials.clear() }

    internal fun encode() = Cbor.encode(
        mapOf(
            1L to master,
            2L to credentials.map { c ->
                mapOf(
                    1L to c.id, 2L to c.rpId, 3L to c.rpName, 4L to c.userId, 5L to c.userName,
                    6L to c.displayName, 7L to c.discoverable, 8L to c.createdAt, 9L to c.generation,
                )
            },
        ),
    )

    internal companion object {
        fun decode(b: ByteArray): Payload {
            val m = Cbor.decode(b).asMap()
            val creds = (m[2L] as? List<*> ?: throw CborException("No passkey list")).map {
                val c = it.asMap()
                Credential(
                    c.bytes(1L), c.text(2L), c[3L] as String?, c.bytes(4L), c[5L] as String?, c[6L] as String?,
                    c[7L] as? Boolean ?: false, c.long(8L), c.long(9L),
                )
            }
            return Payload(m.bytes(1L), creds.toMutableList())
        }
    }
}

/**
 * The readable part of the key file. It is authenticated together with the payload.
 * [index] holds salted hashes of passkey IDs, so the app can tell a computer whether it knows a
 * passkey without decrypting anything. It reveals how many passkeys exist, but not for which sites.
 */
class Header(
    val keyId: ByteArray,
    val generation: Long,
    val createdAt: Long,
    val kdf: KdfParams,
    val kdfSalt: ByteArray,
    val recoveryNonce: ByteArray,
    val recoveryWrapped: ByteArray,
    val device: DeviceSlot?,
    val indexSalt: ByteArray,
    val index: List<ByteArray>,
) {
    fun knows(rpId: String, credentialId: ByteArray): Boolean {
        val h = indexEntry(indexSalt, rpId, credentialId)
        return index.any { it.contentEquals(h) }
    }

    internal fun recoveryAad() = recoveryAad(keyId, kdf, kdfSalt)

    internal fun with(generation: Long, device: DeviceSlot?, credentials: List<Credential>) = Header(
        keyId, generation, createdAt, kdf, kdfSalt, recoveryNonce, recoveryWrapped, device, indexSalt,
        credentials.map { indexEntry(indexSalt, it.rpId, it.id) },
    )

    companion object {
        internal fun recoveryAad(keyId: ByteArray, kdf: KdfParams, salt: ByteArray) = Cbor.encode(
            listOf("plk-fido2/recovery/v1", keyId, kdf.memoryKib, kdf.iterations, kdf.parallelism, salt),
        )

        private fun indexEntry(salt: ByteArray, rpId: String, id: ByteArray) =
            Crypto.sha256(salt, Crypto.sha256(rpId.toByteArray(Charsets.UTF_8)), id).copyOf(16)
    }
}

/**
 * Layout: magic(8) | version(2) | header length(4) | header (CBOR) | nonce(12) | AES-256-GCM payload.
 * Everything before the nonce is the payload's additional authenticated data.
 */
internal class KeyImage(val header: Header, private val aad: ByteArray, private val nonce: ByteArray, private val sealed: ByteArray) {

    fun open(dek: ByteArray): Payload {
        val plain = try {
            Crypto.open(dek, nonce, aad, sealed)
        } catch (e: GeneralSecurityException) {
            throw DamagedKeyException("The key file was changed or is damaged", e)
        }
        try {
            return Payload.decode(plain)
        } catch (e: Exception) {
            throw DamagedKeyException("The key file has unreadable contents", e)
        } finally {
            plain.wipe()
        }
    }

    companion object {
        private val MAGIC = "PLKFIDO2".toByteArray(Charsets.US_ASCII)
        private const val VERSION = 1
        private const val PREFIX = 14
        private const val MAX_HEADER = 4 shl 20

        fun parse(b: ByteArray): KeyImage {
            if (b.size < PREFIX || !b.copyOf(8).contentEquals(MAGIC)) throw DamagedKeyException("Not a FIDO2 key file")
            val buf = ByteBuffer.wrap(b, 8, b.size - 8)
            val version = buf.short.toInt()
            if (version != VERSION) throw DamagedKeyException("Unsupported key file version $version")
            val len = buf.int
            if (len !in 1..MAX_HEADER || b.size < PREFIX + len + 12 + 16) throw DamagedKeyException("The key file is truncated")
            val end = PREFIX + len
            val header = try {
                decodeHeader(b.copyOfRange(PREFIX, end))
            } catch (e: Exception) {
                throw DamagedKeyException("The key file header is unreadable", e)
            }
            if (!header.kdf.isSane()) throw DamagedKeyException("The key file header is invalid")
            return KeyImage(header, b.copyOf(end), b.copyOfRange(end, end + 12), b.copyOfRange(end + 12, b.size))
        }

        fun seal(header: Header, payload: Payload, dek: ByteArray): ByteArray {
            val h = encodeHeader(header)
            val aad = ByteBuffer.allocate(PREFIX + h.size).put(MAGIC).putShort(VERSION.toShort()).putInt(h.size).put(h).array()
            val nonce = Crypto.randomBytes(12)
            val plain = payload.encode()
            try {
                return aad + nonce + Crypto.seal(dek, nonce, aad, plain)
            } finally {
                plain.wipe()
            }
        }

        private fun encodeHeader(h: Header) = Cbor.encode(
            mapOf(
                1L to h.keyId, 2L to h.generation, 3L to h.createdAt,
                4L to listOf(h.kdf.memoryKib, h.kdf.iterations, h.kdf.parallelism), 5L to h.kdfSalt,
                6L to h.recoveryNonce, 7L to h.recoveryWrapped,
                8L to h.device?.let { mapOf(1L to it.alias, 2L to it.iv, 3L to it.wrapped) },
                9L to h.indexSalt, 10L to h.index,
            ),
        )

        private fun decodeHeader(b: ByteArray): Header {
            val m = Cbor.decode(b).asMap()
            val k = (m[4L] as List<*>).map { Math.toIntExact(it as Long) }
            return Header(
                m.bytes(1L), m.long(2L), m.long(3L), KdfParams(k[0], k[1], k[2]), m.bytes(5L), m.bytes(6L), m.bytes(7L),
                m[8L]?.asMap()?.let { DeviceSlot(it.text(1L), it.bytes(2L), it.bytes(3L)) },
                m.bytes(9L), (m[10L] as List<*>).map { it as ByteArray },
            )
        }
    }
}
