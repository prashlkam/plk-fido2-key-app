package dev.plk.fido2key.core.transport

import dev.plk.fido2key.core.cbor.Cbor
import dev.plk.fido2key.core.ctap.CancelSignal
import dev.plk.fido2key.core.key.hex
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString
import java.io.Closeable
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

sealed interface HybridState {
    /** Opening the encrypted tunnel over the internet. */
    data object Connecting : HybridState
    /** Broadcasting over Bluetooth until the computer notices. */
    data object FindingComputer : HybridState
    data object Connected : HybridState
    data object Done : HybridState
    data class Failed(val reason: String) : HybridState
}

/**
 * One sign-in started by scanning a browser's QR code (CTAP 2.2 hybrid transport). The computer and the phone
 * exchange CTAP2 messages through a public tunnel server that sees only encrypted data. The computer can
 * complete the handshake only if it received the phone's Bluetooth broadcast, so it has to be nearby.
 *
 * @param advertise broadcasts 20 bytes of FIDO service data until closed, and reports a failure to its second argument.
 * @param handler runs one CTAP2 message and may block for as long as the user takes.
 * @param onState called from any thread. [HybridState.Done] and [HybridState.Failed] are final.
 */
class HybridSession(
    private val qr: HybridQr,
    private val advertise: (ByteArray, (String) -> Unit) -> Closeable,
    private val handler: (ByteArray, CancelSignal) -> ByteArray,
    private val server: String = TUNNEL_SERVER,
    private val computerTimeoutMs: Long = 90_000,
    private val onState: (HybridState) -> Unit,
) : Closeable {
    private val worker = Executors.newSingleThreadExecutor()
    private val timer = Executors.newSingleThreadScheduledExecutor()
    private val cancel = CancelSignal()
    private var timeout: ScheduledFuture<*>? = null
    private var socket: WebSocket? = null
    private var broadcast: Closeable? = null
    private var advert = ByteArray(0)
    private var cipher: HybridCipher? = null
    private var busy = false
    private var answered = false
    private var over = false

    @Synchronized fun start() {
        onState(HybridState.Connecting)
        val request = Request.Builder().url("$server/cable/new/${qr.tunnelId().hex()}").header(PROTOCOL_HEADER, PROTOCOL).build()
        socket = client.newWebSocket(request, listener)
    }

    private val listener = object : WebSocketListener() {
        override fun onOpen(webSocket: WebSocket, response: Response) = guarded("The tunnel server gave an unexpected answer. Try again.") {
            require(response.header(PROTOCOL_HEADER) == PROTOCOL)
            val routingId = response.header("X-caBLE-Routing-ID")!!.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            advert = newAdvert(routingId, TUNNEL_SERVER_ID)
            onState(HybridState.FindingComputer)
            expire("The computer didn't answer. Turn on Bluetooth on it, keep the phone close, and scan a new code.")
            broadcast = advertise(qr.sealAdvert(advert)) { finish(HybridState.Failed(it)) }
            if (over) broadcast?.close() // it failed right away
        }

        override fun onMessage(webSocket: WebSocket, bytes: ByteString) = guarded("The secure connection to the computer failed. Scan a new code.") {
            require(bytes.size <= MAX_FRAME)
            val c = cipher
            if (c == null) shakeHands(bytes.toByteArray()) else receive(c.open(bytes.toByteArray()))
        }

        // Only binary messages are allowed.
        override fun onMessage(webSocket: WebSocket, text: String) = guarded("The computer sent something unexpected.") { error("text") }
        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) = ended()
        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) = when {
            synchronized(this@HybridSession) { advert.isNotEmpty() } -> ended()
            else -> finish(HybridState.Failed("Can't reach the passkey tunnel server. Check the phone's internet connection."))
        }
    }

    private fun shakeHands(message: ByteArray) {
        val (reply, c) = HybridHandshake.respond(message, qr.peer, qr.psk(advert))
        cipher = c
        broadcast?.close()
        broadcast = null
        socket!!.send(reply.toByteString())
        // The computer learns the key's abilities here, so it needn't ask.
        val info = handler(byteArrayOf(GET_INFO), cancel)
        send(Cbor.encode(mapOf(1L to info.copyOfRange(1, info.size))))
        onState(HybridState.Connected)
        expire("The computer connected but sent no request. Scan a new code.")
    }

    private fun receive(message: ByteArray) {
        when (message[0].toInt()) {
            SHUTDOWN -> ended()
            CTAP -> {
                check(!busy)
                busy = true
                timeout?.cancel(false) // the user has their own time limit
                worker.execute {
                    val reply = try { handler(message.copyOfRange(1, message.size), cancel) } catch (_: Exception) { byteArrayOf(0x7F) }
                    synchronized(this) {
                        if (over) return@execute
                        busy = false
                        answered = true
                        send(byteArrayOf(CTAP.toByte()) + reply)
                        expire(null)
                    }
                }
            }
            UPDATE -> {} // nothing is defined for this direction
            else -> error("Unknown message type")
        }
    }

    private fun send(message: ByteArray) { socket!!.send(cipher!!.seal(message).toByteString()) }

    /** Ends the session if the computer stays silent: with an error, or normally if [reason] is null. */
    private fun expire(reason: String?) {
        timeout?.cancel(false)
        timeout = timer.schedule({ finish(reason?.let(HybridState::Failed) ?: HybridState.Done) }, computerTimeoutMs, TimeUnit.MILLISECONDS)
    }

    private fun ended() = finish(
        if (synchronized(this) { answered || busy }) HybridState.Done
        else HybridState.Failed("The connection to the computer ended early. Scan a new code to try again."),
    )

    private fun guarded(reason: String, block: () -> Unit) {
        try {
            synchronized(this) { if (!over) block() }
        } catch (_: Exception) {
            finish(HybridState.Failed(reason))
        }
    }

    private fun finish(state: HybridState?) {
        synchronized(this) {
            if (over) return
            over = true
            runCatching { broadcast?.close() }
            if (socket?.close(1000, null) != true) socket?.cancel()
            timer.shutdownNow()
            worker.shutdown()
        }
        cancel.cancel()
        state?.let(onState)
    }

    /** Stops without a final state, and withdraws a request that is waiting for the user. */
    override fun close() = finish(null)

    companion object {
        /** Google's tunnel server, which has number 0 in the specification. Every browser knows it. */
        const val TUNNEL_SERVER = "https://cable.ua5v.com"
        private const val TUNNEL_SERVER_ID = 0
        private const val PROTOCOL_HEADER = "Sec-WebSocket-Protocol"
        private const val PROTOCOL = "fido.cable"
        private const val MAX_FRAME = 1 shl 20
        private const val GET_INFO: Byte = 4
        private const val SHUTDOWN = 0
        private const val CTAP = 1
        private const val UPDATE = 2
        private val client by lazy { OkHttpClient() }
    }
}
