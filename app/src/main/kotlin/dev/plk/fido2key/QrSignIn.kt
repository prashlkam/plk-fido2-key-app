package dev.plk.fido2key

import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.content.Context
import android.os.ParcelUuid
import dev.plk.fido2key.core.ctap.Ctap2
import dev.plk.fido2key.core.transport.HybridQr
import dev.plk.fido2key.core.transport.HybridSession
import dev.plk.fido2key.core.transport.HybridState
import dev.plk.fido2key.core.transport.NotAPasskeyCode
import kotlinx.coroutines.flow.MutableStateFlow
import java.io.Closeable

/** Answers the QR code that a browser shows for "use a phone". Callers must hold BLUETOOTH_ADVERTISE. */
class QrSignIn(private val context: Context, private val newEngine: () -> Ctap2) {
    /** Null when nothing was scanned. */
    val state = MutableStateFlow<HybridState?>(null)
    private var session: HybridSession? = null
    @Volatile private var current: Any? = null

    fun start(code: String) {
        stop()
        val qr = try { HybridQr.parse(code) } catch (e: NotAPasskeyCode) {
            state.value = HybridState.Failed(e.message!!)
            return
        }
        val mine = Any().also { current = it }
        // The previous session may still report its end after this one has begun.
        session = HybridSession(qr, ::advertise, newEngine()::handle) { if (current === mine) state.value = it }.also { it.start() }
    }

    fun stop() {
        current = null
        session?.close()
        session = null
        // A final message stays readable; an unfinished step would be untrue now.
        if (state.value !is HybridState.Failed) state.value = null
    }

    /** Broadcasts [payload] as FIDO service data. This needs no pairing and doesn't make the phone connectable. */
    @SuppressLint("MissingPermission")
    private fun advertise(payload: ByteArray, onError: (String) -> Unit): Closeable {
        val advertiser = context.getSystemService(BluetoothManager::class.java)?.adapter?.bluetoothLeAdvertiser
        if (advertiser == null) {
            onError("This phone can't send the Bluetooth signal that QR sign-in needs. Check that Bluetooth is on.")
            return Closeable {}
        }
        val callback = object : AdvertiseCallback() {
            override fun onStartFailure(errorCode: Int) = onError("The phone couldn't send its Bluetooth signal (error $errorCode). Turn Bluetooth off and on, then try again.")
        }
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
            .setConnectable(false)
            .build()
        val data = AdvertiseData.Builder().addServiceUuid(FIDO).addServiceData(FIDO, payload).build()
        advertiser.startAdvertising(settings, data, callback)
        return Closeable { runCatching { advertiser.stopAdvertising(callback) } }
    }

    private companion object {
        val FIDO: ParcelUuid = ParcelUuid.fromString("0000fff9-0000-1000-8000-00805f9b34fb")
    }
}
