package dev.plk.fido2key

import android.app.Activity
import android.hardware.biometrics.BiometricManager.Authenticators
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import kotlinx.coroutines.suspendCancellableCoroutine
import javax.crypto.Cipher
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

class VerificationFailed(message: String) : Exception(message)

/**
 * Shows Android's fingerprint / face / PIN prompt for [cipher]. Only the returned cipher works; the
 * original stays locked in the secure hardware if the check fails or is cancelled.
 */
suspend fun Activity.verifyUser(cipher: Cipher, title: String, subtitle: String): Cipher = suspendCancellableCoroutine { c ->
    val signal = CancellationSignal()
    c.invokeOnCancellation { signal.cancel() }
    val callback = object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
            val unlocked = result.cryptoObject?.cipher
            if (!c.isActive) return
            if (unlocked != null) c.resume(unlocked) else c.resumeWithException(VerificationFailed("Verification failed"))
        }

        override fun onAuthenticationError(errorCode: Int, message: CharSequence) {
            if (c.isActive) c.resumeWithException(VerificationFailed(message.toString()))
        }
    }
    BiometricPrompt.Builder(this)
        .setTitle(title)
        .setSubtitle(subtitle)
        .setAllowedAuthenticators(Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL)
        .build()
        .authenticate(BiometricPrompt.CryptoObject(cipher), signal, mainExecutor, callback)
}
