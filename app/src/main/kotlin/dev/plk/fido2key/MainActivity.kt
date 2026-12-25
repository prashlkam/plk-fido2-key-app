package dev.plk.fido2key

import android.Manifest
import android.app.KeyguardManager
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.nfc.NfcAdapter
import android.nfc.cardemulation.CardEmulation
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.lifecycle.lifecycleScope
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import dev.plk.fido2key.core.cloud.Backup
import dev.plk.fido2key.core.cloud.Backups
import dev.plk.fido2key.core.ctap.AuthRequest
import dev.plk.fido2key.core.ctap.PendingRequest
import dev.plk.fido2key.core.ctap.RequestKind
import dev.plk.fido2key.core.key.DeviceSlot
import dev.plk.fido2key.core.key.KeyFiles
import dev.plk.fido2key.core.key.PendingKey
import dev.plk.fido2key.core.key.WrongPassphraseException
import dev.plk.fido2key.core.key.wipe
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class NfcStatus { UNSUPPORTED, OFF, ON }

/** Steps of a restore that need the user. */
sealed interface RestoreStep {
    data class Choose(val cloud: Cloud, val backups: List<Backup>) : RestoreStep
    data class Unlock(val files: KeyFiles, val error: String? = null) : RestoreStep
}

class MainActivity : ComponentActivity() {
    private val app get() = application as App
    private lateinit var cloud: CloudSignIn

    val busy = MutableStateFlow<String?>(null)
    val message = MutableStateFlow<String?>(null)
    val restore = MutableStateFlow<RestoreStep?>(null)
    val nfcSecondsLeft = MutableStateFlow(0)
    val nfcStatus = MutableStateFlow(NfcStatus.UNSUPPORTED)
    private var bluetoothWanted = false
    private var countdown: Job? = null

    private val bluetoothPermissions = arrayOf(Manifest.permission.BLUETOOTH_CONNECT, Manifest.permission.BLUETOOTH_ADVERTISE)
    private val askPermissions = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { granted ->
        if (granted.values.all { it }) startBluetooth() else message.value = "The Bluetooth key needs the Nearby devices permission."
    }
    private val askQrPermissions = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { granted ->
        if (granted.values.all { it }) scanQr() else message.value = "QR sign-in needs the Nearby devices permission, to show the computer that this phone is close."
    }
    private val askQrEnable = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK) scanQr()
    }
    private val askEnable = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { app.bluetooth.start() }
    private val askDiscoverable = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_CANCELED) message.value = "The phone stays hidden from new computers until you allow this."
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        cloud = CloudSignIn(this)
        enableEdgeToEdge()
        // Keeps the recovery passphrase out of screenshots and the app switcher.
        if (!BuildConfig.DEBUG) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setContent { AppUi(app, this) }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        cloud.onNewIntent(intent)
    }

    override fun onStart() {
        super.onStart()
        app.refresh()
        if (bluetoothWanted && hasBluetoothPermission()) app.bluetooth.start()
    }

    override fun onResume() {
        super.onResume()
        val adapter = NfcAdapter.getDefaultAdapter(this)
        nfcStatus.value = when {
            adapter == null || !packageManager.hasSystemFeature(PackageManager.FEATURE_NFC_HOST_CARD_EMULATION) -> NfcStatus.UNSUPPORTED
            !adapter.isEnabled -> NfcStatus.OFF
            else -> NfcStatus.ON
        }
        // While this app is open it answers FIDO readers, even if another app also could.
        if (nfcStatus.value == NfcStatus.ON) {
            runCatching { CardEmulation.getInstance(adapter).setPreferredService(this, ComponentName(this, NfcCardService::class.java)) }
        }
    }

    override fun onPause() {
        if (nfcStatus.value == NfcStatus.ON) runCatching {
            CardEmulation.getInstance(NfcAdapter.getDefaultAdapter(this)).unsetPreferredService(this)
        }
        super.onPause()
    }

    override fun onStop() {
        // An approval must not outlive the moment it was given, and Android ends the HID role in the background anyway.
        cancelNfc()
        app.pending.value?.deny()
        app.bluetooth.stop()
        app.qr.stop()
        super.onStop()
    }

    // Bluetooth

    private fun hasBluetoothPermission() =
        bluetoothPermissions.all { checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }

    fun startBluetooth() {
        if (!hasBluetoothPermission()) return askPermissions.launch(bluetoothPermissions)
        bluetoothWanted = true
        app.bluetooth.start()
    }

    fun turnOnBluetooth() = askEnable.launch(Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE))
    fun stopBluetooth() { bluetoothWanted = false; app.bluetooth.stop() }
    fun connect(device: BluetoothDevice) = app.bluetooth.connect(device)

    fun makeDiscoverable() = askDiscoverable.launch(
        Intent(BluetoothAdapter.ACTION_REQUEST_DISCOVERABLE).putExtra(BluetoothAdapter.EXTRA_DISCOVERABLE_DURATION, 120),
    )

    // QR sign-in

    /** Everything the sign-in needs is settled before the camera opens, because the code is only valid briefly. */
    fun scanQr() {
        if (!hasBluetoothPermission()) return askQrPermissions.launch(bluetoothPermissions)
        val adapter = getSystemService(BluetoothManager::class.java)?.adapter
        if (adapter == null) { message.value = "This phone has no Bluetooth, which QR sign-in needs."; return }
        if (!adapter.isEnabled) return askQrEnable.launch(Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE))
        app.lastResult.value = null
        val options = GmsBarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).enableAutoZoom().build()
        GmsBarcodeScanning.getClient(this, options).startScan()
            .addOnSuccessListener { app.qr.start(it.rawValue.orEmpty()) }
            .addOnFailureListener {
                message.value = "The QR scanner couldn't open. It comes with Google Play services and is downloaded on first use, so check the internet connection and try again in a minute."
            }
    }

    // Authenticate

    /** Fingerprint, face or PIN, then the data key. Fails without a result if the check does. */
    private suspend fun unlock(title: String, subtitle: String): ByteArray {
        val slot = withContext(Dispatchers.IO) { app.vault.header().device }
            ?: throw VerificationFailed("This key isn't locked to this phone yet")
        val cipher = verifyUser(DeviceKey.unwrapCipher(slot), title, subtitle)
        return withContext(Dispatchers.IO) { cipher.doFinal(slot.wrapped) }
    }

    fun approve(p: PendingRequest) {
        if (!p.needsVerification) return p.confirm()
        val job = lifecycleScope.launch {
            try {
                p.approve(unlock(title(p.request), p.request.rpId.orEmpty()))
            } catch (e: Exception) {
                p.deny()
                if (e !is CancellationException && e !is VerificationFailed) message.value = readable(e)
            }
        }
        p.cancel.onCancel { job.cancel() } // also closes the fingerprint prompt
    }

    fun title(r: AuthRequest) = when (r.kind) {
        RequestKind.REGISTER -> "Create a passkey"
        RequestKind.SIGN_IN -> "Sign in"
        RequestKind.IDENTIFY -> "Use this key?"
    }

    fun approveForNfc() = run(null) {
        app.lastResult.value = null
        app.nfcGrant.arm(unlock("Approve one NFC request", "Then hold the phone to the reader"))
        countdown?.cancel()
        countdown = lifecycleScope.launch {
            do {
                val left = app.nfcGrant.remaining()
                nfcSecondsLeft.value = ((left + 999) / 1000).toInt()
                delay(200)
            } while (left > 0)
        }
    }

    fun cancelNfc() { app.nfcGrant.clear(); countdown?.cancel(); nfcSecondsLeft.value = 0 }

    // Key management

    private fun requireScreenLock() {
        if (!getSystemService(KeyguardManager::class.java).isDeviceSecure) {
            throw IllegalStateException("Set a PIN, pattern or password on this phone first. It protects the key.")
        }
    }

    /** Locks [key] to this phone and stores it. The current key file changes only at the very last step. */
    private suspend fun install(key: PendingKey, replace: Boolean) {
        val (alias, cipher) = withContext(Dispatchers.IO) { DeviceKey.create() }
        try {
            val unlocked = verifyUser(cipher, "Lock the key to this phone", "You'll confirm like this for every sign-in")
            withContext(Dispatchers.IO) {
                app.vault.install(key, DeviceSlot(alias, unlocked.iv, unlocked.doFinal(key.dek)), replace)
            }
        } catch (e: Exception) {
            DeviceKey.delete(alias)
            throw e
        }
        withContext(Dispatchers.IO) { DeviceKey.deleteAllExcept(alias) }
    }

    fun generate(passphrase: String) = run("Creating the key…") {
        requireScreenLock()
        check(!app.vault.exists()) { "A key already exists" }
        val key = withContext(Dispatchers.Default) { withChars(passphrase) { app.vault.generate(it) } }
        try { install(key, replace = false) } finally { key.wipe() }
        app.refresh()
        message.value = "Key created. Back it up now, so losing this phone doesn't lock you out."
    }

    fun backUp(to: Cloud) = run("Backing up to ${to.label}…") {
        val store = cloud.open(to)
        withContext(Dispatchers.IO) {
            val files = app.vault.files()
            val header = app.vault.header()
            // Another passkey could arrive between the two reads; the pair below has to describe one version.
            check(app.vault.files().hash == files.hash) { "The key changed during the backup. Try again." }
            Backups(store).save(header, files)
            app.recordBackup(header)
        }
        message.value = "Backed up to ${to.label}. The uploaded copy was downloaded again and matches."
    }

    private var openBackups: Backups? = null

    fun findBackups(from: Cloud) = run("Looking in ${from.label}…") {
        requireScreenLock()
        val backups = Backups(cloud.open(from)).also { openBackups = it }
        val found = withContext(Dispatchers.IO) { backups.list() }
        if (found.isEmpty()) message.value = "No backup found in ${from.label}." else restore.value = RestoreStep.Choose(from, found)
    }

    fun download(b: Backup) = run("Downloading and checking…") {
        restore.value = null
        val files = withContext(Dispatchers.IO) { openBackups!!.load(b) }
        restore.value = RestoreStep.Unlock(files)
    }

    fun finishRestore(step: RestoreStep.Unlock, passphrase: String) = run("Restoring…") {
        restore.value = null
        val key = try {
            withContext(Dispatchers.Default) { withChars(passphrase) { app.vault.openBackup(step.files, it) } }
        } catch (e: WrongPassphraseException) {
            restore.value = step.copy(error = "Wrong passphrase. Nothing was changed.")
            return@run
        }
        try { install(key, replace = true) } finally { key.wipe() }
        cancelNfc()
        withContext(Dispatchers.IO) { app.recordBackup(app.vault.header()) }
        message.value = "Key restored and locked to this phone."
    }

    fun cancelBusy() = cloud.abandon()

    private inline fun <T> withChars(s: String, block: (CharArray) -> T): T {
        val c = s.toCharArray()
        try { return block(c) } finally { c.fill('\u0000') }
    }

    /** Runs one operation at a time and shows its error, if any. */
    private fun run(label: String?, block: suspend () -> Unit) {
        if (busy.value != null) return
        busy.value = label
        lifecycleScope.launch {
            try {
                block()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                message.value = readable(e)
            } finally {
                busy.value = null
                app.refresh()
            }
        }
    }

    private fun readable(e: Exception) = when (e) {
        is java.net.UnknownHostException, is java.net.SocketTimeoutException -> "Can't reach the cloud service. Check the internet connection."
        else -> e.message ?: "Something went wrong (${e.javaClass.simpleName})"
    }
}
