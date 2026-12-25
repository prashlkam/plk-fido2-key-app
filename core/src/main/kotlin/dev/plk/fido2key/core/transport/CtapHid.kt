package dev.plk.fido2key.core.transport

import dev.plk.fido2key.core.ctap.CancelSignal
import java.io.Closeable
import java.nio.ByteBuffer
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/**
 * CTAPHID message framing for one connected computer.
 *
 * @param send delivers one report of exactly [reportSize] bytes; may block.
 * @param handler runs one CTAP2 message and may block for as long as the user takes.
 */
class CtapHid(
    private val reportSize: Int,
    private val send: (ByteArray) -> Unit,
    private val handler: (ByteArray, CancelSignal) -> ByteArray,
) : Closeable {
    private class Incoming(val cid: Int, val cmd: Int, val data: ByteBuffer, var seq: Int = 0, var last: Long = System.nanoTime())
    private class Active(val cid: Int, val cancel: CancelSignal = CancelSignal())

    private val worker = Executors.newSingleThreadExecutor()
    private val timer = Executors.newSingleThreadScheduledExecutor()
    private val sendLock = Any()
    private var nextCid = 1
    private var incoming: Incoming? = null
    private var active: Active? = null

    /** Handles one report from the computer. Shorter reports are treated as zero-padded. */
    @Synchronized
    fun onReport(report: ByteArray) {
        if (report.size < 5) return
        val r = ByteBuffer.wrap(report.copyOf(maxOf(report.size, reportSize)))
        val cid = r.int
        val type = r.get().toInt() and 0xFF
        if (cid == 0) return
        incoming?.let { if (System.nanoTime() - it.last > TimeUnit.SECONDS.toNanos(3)) incoming = null }
        if (type and 0x80 != 0) start(cid, type and 0x7F, r) else resume(cid, type, r)
    }

    private fun start(cid: Int, cmd: Int, r: ByteBuffer) {
        val length = r.short.toInt() and 0xFFFF
        if (cmd == CANCEL) {
            active?.takeIf { it.cid == cid }?.cancel?.cancel()
            return
        }
        if (cmd == INIT) return init(cid, length, r)
        if (cid == BROADCAST || cid !in 1 until nextCid) return error(cid, ERR_INVALID_CHANNEL)
        val other = incoming
        if (active != null || (other != null && other.cid != cid)) return error(cid, ERR_CHANNEL_BUSY)
        if (other != null) { incoming = null; return error(cid, ERR_INVALID_SEQ) }
        if (length > MAX_PAYLOAD) return error(cid, ERR_INVALID_LEN)
        val m = Incoming(cid, cmd, ByteBuffer.allocate(length))
        append(m, r)
    }

    private fun resume(cid: Int, seq: Int, r: ByteBuffer) {
        val m = incoming?.takeIf { it.cid == cid } ?: return
        if (seq != m.seq) { incoming = null; return error(cid, ERR_INVALID_SEQ) }
        m.seq++
        m.last = System.nanoTime()
        append(m, r)
    }

    private fun append(m: Incoming, r: ByteBuffer) {
        val n = minOf(m.data.remaining(), reportSize - r.position())
        repeat(n) { m.data.put(r.get()) }
        if (m.data.hasRemaining()) { incoming = m; return }
        incoming = null
        dispatch(m.cid, m.cmd, m.data.array())
    }

    private fun init(cid: Int, length: Int, r: ByteBuffer) {
        if (length != 8) return error(cid, ERR_INVALID_LEN)
        val nonce = ByteArray(8).also(r::get)
        val assigned = if (cid == BROADCAST) nextCid++ else cid
        // INIT on a busy channel aborts what it was doing.
        if (incoming?.cid == cid) incoming = null
        active?.takeIf { it.cid == cid }?.let { active = null; it.cancel.cancel() }
        val body = ByteBuffer.allocate(17).put(nonce).putInt(assigned)
            .put(2).put(1).put(0).put(0).put((CAP_CBOR or CAP_NMSG).toByte()).array()
        reply(cid, INIT, body)
    }

    private fun dispatch(cid: Int, cmd: Int, data: ByteArray) {
        when (cmd) {
            PING -> reply(cid, PING, data)
            CBOR -> run(cid, data)
            else -> error(cid, ERR_INVALID_CMD)
        }
    }

    private fun run(cid: Int, data: ByteArray) {
        val a = Active(cid).also { active = it }
        worker.execute {
            // Tells the computer we're still here while the user decides.
            val keepAlive: ScheduledFuture<*> = timer.scheduleWithFixedDelay({
                ifActive(a) { write(cid, KEEPALIVE, byteArrayOf(STATUS_UP_NEEDED)) }
            }, 100, 100, TimeUnit.MILLISECONDS)
            val result = try { handler(data, a.cancel) } catch (_: Exception) { byteArrayOf(0x7F) }
            keepAlive.cancel(false)
            // Free the channel first: the computer may send its next message as soon as it has the reply.
            synchronized(sendLock) {
                val current = synchronized(this) { (active === a).also { if (it) active = null } }
                if (current) runCatching { write(cid, CBOR, result) }
            }
        }
    }

    private fun ifActive(a: Active, block: () -> Unit) = synchronized(sendLock) {
        if (synchronized(this) { active === a }) runCatching(block)
    }

    private fun error(cid: Int, code: Int) = reply(cid, ERROR, byteArrayOf(code.toByte()))

    // Replies made while holding the state lock go through the timer thread, so locks are always taken in one order.
    private fun reply(cid: Int, cmd: Int, data: ByteArray) {
        if (!timer.isShutdown) timer.execute { synchronized(sendLock) { runCatching { write(cid, cmd, data) } } }
    }

    private fun write(cid: Int, cmd: Int, data: ByteArray) {
        var pos = minOf(data.size, reportSize - 7)
        send(ByteBuffer.allocate(reportSize).putInt(cid).put((cmd or 0x80).toByte()).putShort(data.size.toShort()).put(data, 0, pos).array())
        var seq = 0
        while (pos < data.size) {
            val n = minOf(data.size - pos, reportSize - 5)
            send(ByteBuffer.allocate(reportSize).putInt(cid).put((seq++).toByte()).put(data, pos, n).array())
            pos += n
        }
    }

    /** Call when the computer disconnects: withdraws any request that's still waiting. */
    override fun close() {
        synchronized(this) { active?.cancel?.cancel(); active = null; incoming = null }
        worker.shutdown()
        timer.shutdown()
    }

    companion object {
        private const val BROADCAST = -1
        private const val PING = 0x01
        private const val INIT = 0x06
        private const val CBOR = 0x10
        private const val CANCEL = 0x11
        private const val KEEPALIVE = 0x3B
        private const val ERROR = 0x3F
        private const val CAP_CBOR = 0x04
        private const val CAP_NMSG = 0x08
        private const val STATUS_UP_NEEDED: Byte = 2
        private const val ERR_INVALID_CMD = 0x01
        private const val ERR_INVALID_LEN = 0x03
        private const val ERR_INVALID_SEQ = 0x04
        private const val ERR_CHANNEL_BUSY = 0x06
        private const val ERR_INVALID_CHANNEL = 0x0B
        private const val MAX_PAYLOAD = 7609

        /**
         * Android's Bluetooth stack passes at most 64 bytes including its own two, so reports are 62 bytes
         * instead of USB's 64. Computers read the size from the report descriptor.
         */
        const val BLUETOOTH_REPORT_SIZE = 62

        /** FIDO usage page, one input and one output report of [reportSize] bytes, no report ID. */
        fun reportDescriptor(reportSize: Int): ByteArray = intArrayOf(
            0x06, 0xD0, 0xF1, 0x09, 0x01, 0xA1, 0x01,
            0x09, 0x20, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, reportSize, 0x81, 0x02,
            0x09, 0x21, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, reportSize, 0x91, 0x02,
            0xC0,
        ).map { it.toByte() }.toByteArray()
    }
}
