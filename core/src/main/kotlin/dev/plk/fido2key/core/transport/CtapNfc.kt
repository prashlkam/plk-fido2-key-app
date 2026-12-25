package dev.plk.fido2key.core.transport

import java.io.ByteArrayOutputStream

/** CTAP2 over NFC (ISO 7816 APDUs), as the FIDO applet of an emulated card. */
class CtapNfc(private val handler: (ByteArray) -> ByteArray) {
    private var selected = false
    private val chained = ByteArrayOutputStream()
    private var remaining = ByteArray(0)

    fun reset() { selected = false; chained.reset(); remaining = ByteArray(0) }

    fun process(apdu: ByteArray): ByteArray {
        val a = parse(apdu) ?: return sw(0x6700)
        if (a.ins == 0xC0 && a.cla and 0x7F == 0) return if (remaining.isEmpty()) sw(0x6985) else chunk(a.le)
        remaining = ByteArray(0)
        if (a.cla == 0x00 && a.ins == 0xA4) {
            reset()
            if (a.p1 != 0x04 || !a.data.contentEquals(AID)) return sw(0x6A82)
            selected = true
            return "FIDO_2_0".toByteArray(Charsets.US_ASCII) + sw(0x9000)
        }
        if (!selected) return sw(0x6985)
        if (a.cla and 0xEF != 0x80) return sw(0x6E00)
        return when (a.ins) {
            0x10 -> {
                if (chained.size() + a.data.size > MAX_MESSAGE) { chained.reset(); return sw(0x6700) }
                chained.write(a.data, 0, a.data.size)
                if (a.cla and 0x10 != 0) return sw(0x9000)
                val message = chained.toByteArray()
                chained.reset()
                remaining = handler(message)
                if (a.extended) (remaining + sw(0x9000)).also { remaining = ByteArray(0) } else chunk(a.le)
            }
            0x12 -> { reset(); sw(0x9000) } // the reader is done with us
            else -> sw(0x6D00)
        }
    }

    private fun chunk(le: Int): ByteArray {
        val n = minOf(le, remaining.size, 256)
        val out = remaining.copyOf(n)
        remaining = remaining.copyOfRange(n, remaining.size)
        return out + if (remaining.isEmpty()) sw(0x9000) else sw(0x6100 or minOf(remaining.size, 255))
    }

    private class Apdu(val cla: Int, val ins: Int, val p1: Int, val data: ByteArray, val le: Int, val extended: Boolean)

    private fun parse(b: ByteArray): Apdu? {
        if (b.size < 4) return null
        fun u(i: Int) = b[i].toInt() and 0xFF
        fun apdu(data: ByteArray, le: Int, ext: Boolean) = Apdu(u(0), u(1), u(2), data, le, ext)
        if (b.size == 4) return apdu(ByteArray(0), 256, false)
        if (u(4) != 0 || b.size == 5) {
            if (b.size == 5) return apdu(ByteArray(0), if (u(4) == 0) 256 else u(4), false)
            val end = 5 + u(4)
            return when (b.size) {
                end -> apdu(b.copyOfRange(5, end), 256, false)
                end + 1 -> apdu(b.copyOfRange(5, end), if (u(end) == 0) 256 else u(end), false)
                else -> null
            }
        }
        if (b.size < 7) return null
        val n = (u(5) shl 8) or u(6)
        if (b.size == 7) return apdu(ByteArray(0), 65536, true)
        val end = 7 + n
        return if (b.size == end || b.size == end + 2) apdu(b.copyOfRange(7, end), 65536, true) else null
    }

    private fun sw(code: Int) = byteArrayOf((code shr 8).toByte(), code.toByte())

    companion object {
        private const val MAX_MESSAGE = 7609
        val AID: ByteArray = intArrayOf(0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01).map { it.toByte() }.toByteArray()
    }
}
