package dev.plk.fido2key

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothHidDevice
import android.bluetooth.BluetoothHidDeviceAppQosSettings
import android.bluetooth.BluetoothHidDeviceAppSdpSettings
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.os.Handler
import android.os.Looper
import dev.plk.fido2key.core.ctap.Ctap2
import dev.plk.fido2key.core.transport.CtapHid
import kotlinx.coroutines.flow.MutableStateFlow
import java.io.IOException
import java.util.concurrent.Executors

sealed interface BluetoothState {
    data object Off : BluetoothState
    data object Starting : BluetoothState
    /** The phone maker or the current state of Bluetooth doesn't let apps act as an input device. */
    data class Unavailable(val reason: String) : BluetoothState
    data object Ready : BluetoothState
    data class Connecting(val name: String) : BluetoothState
    data class Connected(val name: String) : BluetoothState
}

/**
 * Makes the phone a Bluetooth HID security key. Android only allows this while the app is on screen.
 * Callers must hold BLUETOOTH_CONNECT.
 */
@SuppressLint("MissingPermission")
class BluetoothKey(private val context: Context, private val newEngine: () -> Ctap2) {
    val state = MutableStateFlow<BluetoothState>(BluetoothState.Off)

    private val main = Handler(Looper.getMainLooper())
    private val callbacks = Executors.newSingleThreadExecutor()
    private val adapter get() = context.getSystemService(BluetoothManager::class.java)?.adapter
    private var proxy: BluetoothHidDevice? = null
    @Volatile private var session: Pair<BluetoothDevice, CtapHid>? = null

    private val timeout = Runnable {
        if (state.value == BluetoothState.Starting) fail("This phone doesn't offer the Bluetooth HID device role, so it can't be a Bluetooth security key. Try NFC.")
    }

    fun start() {
        if (state.value !is BluetoothState.Off && state.value !is BluetoothState.Unavailable) return
        val a = adapter ?: return fail("This phone has no Bluetooth.")
        if (!a.isEnabled) return fail("Bluetooth is off. Turn it on and try again.")
        state.value = BluetoothState.Starting
        main.postDelayed(timeout, 5_000)
        if (!a.getProfileProxy(context, listener, BluetoothProfile.HID_DEVICE)) timeout.run()
    }

    fun stop() {
        main.removeCallbacks(timeout)
        endSession()
        proxy?.let {
            runCatching { it.unregisterApp() }
            adapter?.closeProfileProxy(BluetoothProfile.HID_DEVICE, it)
        }
        proxy = null
        state.value = BluetoothState.Off
    }

    /** Computers already paired with this phone. */
    fun pairedDevices(): List<BluetoothDevice> = adapter?.bondedDevices.orEmpty().sortedBy { it.name ?: it.address }

    fun connect(device: BluetoothDevice) {
        val p = proxy ?: return
        p.connectedDevices.filter { it != device }.forEach { p.disconnect(it) }
        state.value = if (p.connect(device)) BluetoothState.Connecting(label(device)) else BluetoothState.Ready
    }

    private fun fail(reason: String) {
        stop()
        state.value = BluetoothState.Unavailable(reason)
    }

    private val listener = object : BluetoothProfile.ServiceListener {
        override fun onServiceConnected(profile: Int, service: BluetoothProfile) {
            if (state.value != BluetoothState.Starting) return // stopped or timed out meanwhile
            val p = service as BluetoothHidDevice
            proxy = p
            val sdp = BluetoothHidDeviceAppSdpSettings(
                "FIDO2 Key", "FIDO2 security key", "PLK", BluetoothHidDevice.SUBCLASS1_COMBO,
                CtapHid.reportDescriptor(CtapHid.BLUETOOTH_REPORT_SIZE),
            )
            val qos = BluetoothHidDeviceAppQosSettings(
                BluetoothHidDeviceAppQosSettings.SERVICE_BEST_EFFORT, 1000, CtapHid.BLUETOOTH_REPORT_SIZE + 1, 2000, 5000,
                BluetoothHidDeviceAppQosSettings.MAX,
            )
            if (!p.registerApp(sdp, null, qos, callbacks, hidCallback)) {
                fail("Android refused the Bluetooth HID role. Another app may be using it, or the phone maker blocks it.")
            }
        }

        override fun onServiceDisconnected(profile: Int) {
            proxy = null
            fail("Bluetooth was turned off.")
        }
    }

    private val hidCallback = object : BluetoothHidDevice.Callback() {
        override fun onAppStatusChanged(pluggedDevice: BluetoothDevice?, registered: Boolean) {
            main.post {
                main.removeCallbacks(timeout)
                if (registered) {
                    if (state.value == BluetoothState.Starting) state.value = BluetoothState.Ready
                } else if (proxy != null) {
                    fail("Android stopped the Bluetooth key. Keep this app open while using it.")
                }
            }
        }

        override fun onConnectionStateChanged(device: BluetoothDevice, newState: Int) {
            when (newState) {
                BluetoothProfile.STATE_CONNECTED -> {
                    endSession()
                    session = device to CtapHid(CtapHid.BLUETOOTH_REPORT_SIZE, { send(device, it) }, newEngine()::handle)
                    state.value = BluetoothState.Connected(label(device))
                }
                BluetoothProfile.STATE_CONNECTING -> state.value = BluetoothState.Connecting(label(device))
                BluetoothProfile.STATE_DISCONNECTED -> {
                    val current = session
                    if (current == null || current.first == device) {
                        endSession()
                        if (proxy != null) state.value = BluetoothState.Ready
                    }
                }
            }
        }

        override fun onInterruptData(device: BluetoothDevice, reportId: Byte, data: ByteArray) {
            session?.takeIf { it.first == device }?.second?.onReport(data)
        }

        override fun onSetReport(device: BluetoothDevice, type: Byte, id: Byte, data: ByteArray) {
            // Some computers deliver output reports this way.
            proxy?.reportError(device, BluetoothHidDevice.ERROR_RSP_SUCCESS)
            if (type == BluetoothHidDevice.REPORT_TYPE_OUTPUT) onInterruptData(device, id, data)
        }

        override fun onGetReport(device: BluetoothDevice, type: Byte, id: Byte, bufferSize: Int) {
            proxy?.reportError(device, BluetoothHidDevice.ERROR_RSP_UNSUPPORTED_REQ)
        }
    }

    private fun send(device: BluetoothDevice, report: ByteArray) {
        // sendReport refuses while the link is congested, so wait briefly for it to clear.
        repeat(200) {
            if (proxy?.sendReport(device, 0, report) == true) return
            Thread.sleep(10)
        }
        throw IOException("Bluetooth connection is stuck")
    }

    private fun endSession() { session?.second?.close(); session = null }
    private fun label(d: BluetoothDevice) = d.name ?: "computer"
}
