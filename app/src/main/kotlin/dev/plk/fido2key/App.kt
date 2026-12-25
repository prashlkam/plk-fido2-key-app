package dev.plk.fido2key

import android.app.Application
import dev.plk.fido2key.core.ctap.AuthRequest
import dev.plk.fido2key.core.ctap.Ctap2
import dev.plk.fido2key.core.ctap.CtapException
import dev.plk.fido2key.core.ctap.CtapStatus
import dev.plk.fido2key.core.ctap.PendingRequest
import dev.plk.fido2key.core.ctap.PromptingAuthorizer
import dev.plk.fido2key.core.ctap.RequestKind
import dev.plk.fido2key.core.ctap.SingleUseGrant
import dev.plk.fido2key.core.key.DamagedKeyException
import dev.plk.fido2key.core.key.Header
import dev.plk.fido2key.core.key.KeyVault
import dev.plk.fido2key.core.key.hex
import kotlinx.coroutines.flow.MutableStateFlow
import java.io.File

/** What the screens need to know about the key file. */
sealed interface KeyState {
    data object None : KeyState
    data class Damaged(val reason: String) : KeyState
    data class Ready(val passkeys: Int, val backedUp: Boolean, val everBackedUp: Boolean, val hardware: Boolean) : KeyState
}

/** Holds everything that outlives a screen. */
class App : Application() {
    lateinit var vault: KeyVault
        private set
    lateinit var bluetooth: BluetoothKey
        private set
    lateinit var qr: QrSignIn
        private set

    val keyState = MutableStateFlow<KeyState>(KeyState.None)
    val pending = MutableStateFlow<PendingRequest?>(null)
    val lastResult = MutableStateFlow<String?>(null)
    val nfcGrant = SingleUseGrant()

    private val prefs by lazy { getSharedPreferences("backup", MODE_PRIVATE) }

    override fun onCreate() {
        super.onCreate()
        vault = KeyVault(File(filesDir, "key"))
        bluetooth = BluetoothKey(this) { engine(PromptingAuthorizer { pending.value = it }) }
        qr = QrSignIn(this) { engine(PromptingAuthorizer { pending.value = it }) }
        refresh()
    }

    fun engine(authorizer: dev.plk.fido2key.core.ctap.Authorizer) =
        Ctap2(vault, authorizer, { runCatching { backedUpGeneration(vault.header()) }.getOrDefault(-1) }, ::onResult)

    fun refresh() {
        keyState.value = try {
            if (!vault.exists()) KeyState.None else {
                val h = vault.header()
                val saved = backedUpGeneration(h)
                KeyState.Ready(h.index.size, saved >= h.generation, saved >= 0, h.device?.let { DeviceKey.isHardwareBacked(it.alias) } ?: false)
            }
        } catch (e: DamagedKeyException) {
            KeyState.Damaged(e.message ?: "The key file is damaged")
        }
    }

    private fun backedUpGeneration(h: Header) = prefs.getLong(h.keyId.hex(), -1)

    fun recordBackup(h: Header) {
        prefs.edit().putLong(h.keyId.hex(), h.generation).apply()
        refresh()
    }

    private fun onResult(request: AuthRequest, error: Throwable?) {
        val site = request.rpId ?: "the computer"
        lastResult.value = when {
            error == null && request.kind == RequestKind.REGISTER -> "Passkey created for $site"
            error == null -> "Signed in to $site"
            error is DamagedKeyException -> "Stopped: ${error.message}. Restore a backup in Settings."
            error is CtapException && error.code == CtapStatus.KEEPALIVE_CANCEL -> "The computer cancelled the request for $site"
            error is CtapException && error.code == CtapStatus.USER_ACTION_TIMEOUT -> "The request for $site timed out"
            error is CtapException && error.code == CtapStatus.NO_CREDENTIALS -> "No passkey for $site on this key"
            else -> "Request for $site was not approved"
        }
        refresh()
    }
}
