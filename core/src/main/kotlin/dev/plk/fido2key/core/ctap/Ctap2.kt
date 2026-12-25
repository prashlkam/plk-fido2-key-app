package dev.plk.fido2key.core.ctap

import dev.plk.fido2key.core.cbor.Cbor
import dev.plk.fido2key.core.cbor.CborException
import dev.plk.fido2key.core.cbor.asMap
import dev.plk.fido2key.core.cbor.bytes
import dev.plk.fido2key.core.cbor.text
import dev.plk.fido2key.core.key.Credential
import dev.plk.fido2key.core.key.Crypto
import dev.plk.fido2key.core.key.DamagedKeyException
import dev.plk.fido2key.core.key.KeyVault
import dev.plk.fido2key.core.key.Payload
import dev.plk.fido2key.core.key.wipe
import java.math.BigInteger
import java.nio.ByteBuffer

object CtapStatus {
    const val OK = 0x00
    const val INVALID_COMMAND = 0x01
    const val INVALID_LENGTH = 0x03
    const val CBOR_UNEXPECTED_TYPE = 0x11
    const val INVALID_CBOR = 0x12
    const val MISSING_PARAMETER = 0x14
    const val CREDENTIAL_EXCLUDED = 0x19
    const val UNSUPPORTED_ALGORITHM = 0x26
    const val OPERATION_DENIED = 0x27
    const val UNSUPPORTED_OPTION = 0x2B
    const val INVALID_OPTION = 0x2C
    const val KEEPALIVE_CANCEL = 0x2D
    const val NO_CREDENTIALS = 0x2E
    const val USER_ACTION_TIMEOUT = 0x2F
    const val NOT_ALLOWED = 0x30
    const val PIN_NOT_SET = 0x35
    const val REQUEST_TOO_LARGE = 0x39
    const val OTHER = 0x7F
}

/**
 * The CTAP2 authenticator, independent of Bluetooth, NFC and Android.
 *
 * Every registration and sign-in needs [Authorizer.authorize] to return the data key, so there is no
 * path to a signature without user verification.
 *
 * @param backedUpGeneration newest key generation known to be safely in a cloud backup, or -1.
 */
class Ctap2(
    private val vault: KeyVault,
    private val authorizer: Authorizer,
    private val backedUpGeneration: () -> Long = { -1 },
    private val onResult: (AuthRequest, Throwable?) -> Unit = { _, _ -> },
    private val clock: () -> Long = System::currentTimeMillis,
) {
    private var pending: List<ByteArray> = emptyList()
    private var pendingSince = 0L

    /** Takes one CTAP2 message (command byte + CBOR) and returns a status byte + CBOR. */
    @Synchronized
    fun handle(message: ByteArray, cancel: CancelSignal = CancelSignal()): ByteArray {
        if (message.isEmpty()) return status(CtapStatus.INVALID_LENGTH)
        if (message.size > MAX_MESSAGE) return status(CtapStatus.REQUEST_TOO_LARGE)
        val command = message[0].toInt() and 0xFF
        if (command != GET_NEXT_ASSERTION) pending = emptyList()
        return try {
            when (command) {
                MAKE_CREDENTIAL -> ok(makeCredential(params(message), cancel))
                GET_ASSERTION -> getAssertion(params(message), cancel)
                GET_INFO -> ok(info())
                GET_NEXT_ASSERTION -> nextAssertion()
                SELECTION -> { authorizer.confirmPresence(AuthRequest(RequestKind.IDENTIFY, null), cancel); status(CtapStatus.OK) }
                // A computer must not be able to erase the key; that is only possible on the phone.
                RESET -> status(CtapStatus.OPERATION_DENIED)
                else -> status(CtapStatus.INVALID_COMMAND)
            }
        } catch (e: CtapException) {
            status(e.code)
        } catch (e: DamagedKeyException) {
            onResult(AuthRequest(RequestKind.SIGN_IN, null), e)
            status(CtapStatus.OPERATION_DENIED)
        } catch (e: CborException) {
            status(CtapStatus.INVALID_CBOR)
        } catch (e: Exception) {
            status(CtapStatus.OTHER)
        }
    }

    private fun params(m: ByteArray) = Cbor.decode(m.copyOfRange(1, m.size)).asMap()

    private fun info(): Map<Long, Any?> = mapOf(
        1L to listOf("FIDO_2_0"),
        3L to AAGUID,
        4L to mapOf("rk" to true, "up" to true, "uv" to vault.exists(), "plat" to false),
        5L to MAX_MESSAGE,
        7L to MAX_LIST,
        8L to CREDENTIAL_ID_LENGTH,
        // Computers treat a Bluetooth HID key as a USB one, so "usb" has to be listed for sign-in to find it.
        // "hybrid" makes browsers offer the QR code.
        9L to listOf("hybrid", "nfc", "usb"),
        10L to listOf(mapOf("alg" to ES256, "type" to PUBLIC_KEY)),
    )

    private fun makeCredential(p: Map<*, *>, cancel: CancelSignal): Map<Long, Any?> {
        val clientDataHash = p.hash(1L)
        val rp = p.required(2L).asMap()
        val rpId = rp.text("id")
        val user = p.required(3L).asMap()
        val userId = user.bytes("id")
        if (userId.size !in 1..64) throw CtapException(CtapStatus.INVALID_LENGTH)
        val algorithms = p.required(4L) as? List<*> ?: throw CtapException(CtapStatus.CBOR_UNEXPECTED_TYPE)
        val request = AuthRequest(RequestKind.REGISTER, rpId, (user["displayName"] ?: user["name"]) as? String)

        rejectPinParameter(p, 8L, request, cancel)
        if (algorithms.none { val a = it.asMap(); a["type"] == PUBLIC_KEY && a["alg"] == ES256.toLong() }) {
            throw CtapException(CtapStatus.UNSUPPORTED_ALGORITHM)
        }
        val options = p[7L]?.asMap() ?: emptyMap<Any, Any?>()
        if (options["up"] == false) throw CtapException(CtapStatus.INVALID_OPTION)
        val discoverable = options["rk"] == true

        requireKey()
        val header = vault.header()
        if (descriptors(p[5L]).any { header.knows(rpId, it) }) {
            authorizer.confirmPresence(request, cancel)
            throw CtapException(CtapStatus.CREDENTIAL_EXCLUDED)
        }

        return unlocked(request, cancel) { dek ->
            vault.update(dek) { payload, generation ->
                val credential = Credential(
                    Crypto.randomBytes(CREDENTIAL_ID_LENGTH), rpId, rp["name"] as? String, userId,
                    user["name"] as? String, user["displayName"] as? String, discoverable, vault.now(), generation,
                )
                if (discoverable) {
                    payload.credentials.removeAll { it.discoverable && it.rpId == rpId && it.userId.contentEquals(userId) }
                }
                payload.credentials += credential
                val scalar = Crypto.privateScalar(payload.master, credential.id, rpId)
                val (x, y) = Crypto.publicPoint(scalar)
                val cose = Cbor.encode(mapOf(1L to 2, 3L to ES256, -1L to 1, -2L to x, -3L to y))
                val authData = authData(rpId, FLAG_UP or FLAG_UV or FLAG_BE or FLAG_AT) +
                    AAGUID + shortBytes(credential.id.size) + credential.id + cose
                mapOf(
                    1L to "packed",
                    2L to authData,
                    3L to mapOf("alg" to ES256, "sig" to Crypto.sign(scalar, authData, clientDataHash)),
                )
            }
        }
    }

    private fun getAssertion(p: Map<*, *>, cancel: CancelSignal): ByteArray {
        val rpId = p.required(1L) as? String ?: throw CtapException(CtapStatus.CBOR_UNEXPECTED_TYPE)
        val clientDataHash = p.hash(2L)
        val request = AuthRequest(RequestKind.SIGN_IN, rpId)
        rejectPinParameter(p, 6L, request, cancel)
        val options = p[5L]?.asMap() ?: emptyMap<Any, Any?>()
        if (options.containsKey("rk")) throw CtapException(CtapStatus.UNSUPPORTED_OPTION)

        requireKey()
        val allowed = descriptors(p[3L])
        val known = vault.header().let { h -> allowed.filter { h.knows(rpId, it) } }
        if (allowed.isNotEmpty() && known.isEmpty()) throw CtapException(CtapStatus.NO_CREDENTIALS)

        if (options["up"] == false) {
            // Browsers send this to ask "do you have one of these passkeys?" before bothering the user.
            // Answer without unlocking anything: the signature is a placeholder that can never verify.
            if (options["uv"] == true) throw CtapException(CtapStatus.INVALID_OPTION)
            val id = known.firstOrNull() ?: throw CtapException(CtapStatus.NO_CREDENTIALS)
            return ok(mapOf(1L to descriptor(id), 2L to authData(rpId, 0), 3L to PLACEHOLDER_SIGNATURE))
        }

        val responses = unlocked(request, cancel) { dek ->
            vault.read(dek) { payload ->
                val matches = if (known.isNotEmpty()) {
                    payload.credentials.filter { c -> c.rpId == rpId && known.any { it.contentEquals(c.id) } }.take(1)
                } else {
                    payload.credentials.filter { it.rpId == rpId && it.discoverable }.sortedByDescending { it.createdAt }.take(MAX_ACCOUNTS)
                }
                if (matches.isEmpty()) throw CtapException(CtapStatus.NO_CREDENTIALS)
                matches.mapIndexed { i, c -> assertion(payload, c, clientDataHash, matches.size, i == 0) }
            }
        }
        // All accounts are signed under the one approval, so the key can be cleared before the computer picks.
        pending = responses.drop(1)
        pendingSince = clock()
        return responses.first()
    }

    private fun assertion(payload: Payload, c: Credential, hash: ByteArray, total: Int, first: Boolean): ByteArray {
        val backedUp = if (c.generation <= backedUpGeneration()) FLAG_BS else 0
        val authData = authData(c.rpId, FLAG_UP or FLAG_UV or FLAG_BE or backedUp)
        val scalar: BigInteger = Crypto.privateScalar(payload.master, c.id, c.rpId)
        val r = mutableMapOf<Long, Any?>(1L to descriptor(c.id), 2L to authData, 3L to Crypto.sign(scalar, authData, hash))
        if (c.discoverable) {
            val user = mutableMapOf<String, Any?>("id" to c.userId)
            if (total > 1) {
                c.userName?.let { user["name"] = it }
                c.displayName?.let { user["displayName"] = it }
            }
            r[4L] = user
        }
        if (first && total > 1) r[5L] = total
        return ok(r)
    }

    private fun nextAssertion(): ByteArray {
        if (pending.isEmpty() || clock() - pendingSince > NEXT_ASSERTION_MS) {
            pending = emptyList()
            throw CtapException(CtapStatus.NOT_ALLOWED)
        }
        pendingSince = clock()
        return pending.first().also { pending = pending.drop(1) }
    }

    /** Runs [block] with the data key released by user verification, and always clears it afterwards. */
    private fun <T> unlocked(request: AuthRequest, cancel: CancelSignal, block: (ByteArray) -> T): T {
        try {
            val dek = authorizer.authorize(request, cancel)
            val result = try {
                if (cancel.isCancelled) throw CtapException(CtapStatus.KEEPALIVE_CANCEL)
                block(dek)
            } finally {
                dek.wipe()
            }
            onResult(request, null)
            return result
        } catch (e: Exception) {
            onResult(request, e)
            throw e
        }
    }

    private fun requireKey() { if (!vault.exists()) throw CtapException(CtapStatus.OPERATION_DENIED) }

    /** This key has no CTAP PIN; the phone verifies the user itself. An empty parameter means "blink if it's you". */
    private fun rejectPinParameter(p: Map<*, *>, key: Long, request: AuthRequest, cancel: CancelSignal) {
        val pin = p[key] ?: return
        if ((pin as? ByteArray)?.isEmpty() == true) {
            authorizer.confirmPresence(request.copy(kind = RequestKind.IDENTIFY), cancel)
        }
        throw CtapException(CtapStatus.PIN_NOT_SET)
    }

    private fun descriptors(list: Any?): List<ByteArray> {
        if (list == null) return emptyList()
        return (list as? List<*> ?: throw CtapException(CtapStatus.CBOR_UNEXPECTED_TYPE))
            .map { it.asMap() }.filter { it["type"] == PUBLIC_KEY }.map { it.bytes("id") }
    }

    private fun descriptor(id: ByteArray) = mapOf("id" to id, "type" to PUBLIC_KEY)

    /** The signature counter stays 0, "not supported": restoring a backup would turn it back and look like a cloned key. */
    private fun authData(rpId: String, flags: Int): ByteArray =
        ByteBuffer.allocate(37).put(Crypto.sha256(rpId.toByteArray(Charsets.UTF_8))).put(flags.toByte()).putInt(0).array()

    private fun Map<*, *>.required(k: Long): Any = this[k] ?: throw CtapException(CtapStatus.MISSING_PARAMETER)

    private fun Map<*, *>.hash(k: Long): ByteArray {
        val h = required(k) as? ByteArray ?: throw CtapException(CtapStatus.CBOR_UNEXPECTED_TYPE)
        if (h.size != 32) throw CtapException(CtapStatus.INVALID_LENGTH)
        return h
    }

    private fun shortBytes(n: Int) = byteArrayOf((n shr 8).toByte(), n.toByte())
    private fun status(code: Int) = byteArrayOf(code.toByte())
    private fun ok(body: Any) = status(CtapStatus.OK) + Cbor.encode(body)

    companion object {
        const val MAX_MESSAGE = 4096
        private const val MAKE_CREDENTIAL = 0x01
        private const val GET_ASSERTION = 0x02
        private const val GET_INFO = 0x04
        private const val RESET = 0x07
        private const val GET_NEXT_ASSERTION = 0x08
        private const val SELECTION = 0x0B

        private const val ES256 = -7
        private const val PUBLIC_KEY = "public-key"
        private const val CREDENTIAL_ID_LENGTH = 32
        private const val MAX_LIST = 16
        private const val MAX_ACCOUNTS = 20
        private const val NEXT_ASSERTION_MS = 30_000L

        private const val FLAG_UP = 0x01
        private const val FLAG_UV = 0x04
        private const val FLAG_BE = 0x08
        private const val FLAG_BS = 0x10
        private const val FLAG_AT = 0x40

        /** Identifies this app as the authenticator model. Randomly chosen; never change it. */
        val AAGUID: ByteArray = "7c1f4b0a93de4e5fa86b2d705ce31f98".chunked(2).map { it.toInt(16).toByte() }.toByteArray()

        /** DER for r=1, s=1. */
        private val PLACEHOLDER_SIGNATURE = byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01)
    }
}
