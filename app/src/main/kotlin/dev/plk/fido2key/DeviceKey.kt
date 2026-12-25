package dev.plk.fido2key

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import dev.plk.fido2key.core.key.DamagedKeyException
import dev.plk.fido2key.core.key.DeviceSlot
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * The Android Keystore key that locks the key file to this phone. Each use needs a fresh fingerprint,
 * strong face or screen-lock check; the secure hardware enforces that, not this app.
 */
object DeviceKey {
    private const val PROVIDER = "AndroidKeyStore"
    private const val PREFIX = "fido2key-"
    private fun store() = KeyStore.getInstance(PROVIDER).apply { load(null) }
    private fun cipher() = Cipher.getInstance("AES/GCM/NoPadding")

    /** Creates a new key and a cipher that can wrap once, after the user is verified. */
    fun create(): Pair<String, Cipher> {
        val alias = PREFIX + UUID.randomUUID()
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
            .build()
        val key = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).run { init(spec); generateKey() }
        return alias to cipher().apply { init(Cipher.ENCRYPT_MODE, key) }
    }

    /** A cipher that can unwrap once, after the user is verified. */
    fun unwrapCipher(slot: DeviceSlot): Cipher {
        val key = store().getKey(slot.alias, null) as? SecretKey
            ?: throw DamagedKeyException("This phone can no longer unlock the key")
        return try {
            cipher().apply { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, slot.iv)) }
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw DamagedKeyException("The screen lock was removed, so this phone can no longer unlock the key", e)
        }
    }

    fun isHardwareBacked(alias: String): Boolean = runCatching {
        val key = store().getKey(alias, null) as SecretKey
        val info = SecretKeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java) as KeyInfo
        info.securityLevel != KeyProperties.SECURITY_LEVEL_SOFTWARE && info.securityLevel != KeyProperties.SECURITY_LEVEL_UNKNOWN
    }.getOrDefault(false)

    fun delete(alias: String) { runCatching { store().deleteEntry(alias) } }

    fun deleteAllExcept(alias: String) {
        runCatching { store().run { aliases().toList().filter { it.startsWith(PREFIX) && it != alias }.forEach(::deleteEntry) } }
    }
}
