package dev.plk.fido2key.core.cbor

import java.io.ByteArrayOutputStream

class CborException(message: String) : Exception(message)

/**
 * The subset of CBOR that CTAP2 uses. Values map to Long, ByteArray, String, List, Map, Boolean and null.
 * Encoding is CTAP2 canonical; decoding is strict about lengths, nesting and duplicate keys.
 */
object Cbor {
    private const val MAX_DEPTH = 8

    fun encode(value: Any?): ByteArray = ByteArrayOutputStream().also { write(it, value) }.toByteArray()

    private fun write(out: ByteArrayOutputStream, v: Any?) {
        when (v) {
            null -> out.write(0xF6)
            is Boolean -> out.write(if (v) 0xF5 else 0xF4)
            is Int -> write(out, v.toLong())
            is Long -> if (v >= 0) head(out, 0, v) else head(out, 1, -1 - v)
            is ByteArray -> { head(out, 2, v.size.toLong()); out.write(v, 0, v.size) }
            is String -> { val b = v.toByteArray(Charsets.UTF_8); head(out, 3, b.size.toLong()); out.write(b, 0, b.size) }
            is List<*> -> { head(out, 4, v.size.toLong()); v.forEach { write(out, it) } }
            is Map<*, *> -> {
                head(out, 5, v.size.toLong())
                v.entries.map { encode(it.key) to it.value }
                    .sortedWith { a, b -> compareKeys(a.first, b.first) }
                    .forEach { (k, value) -> out.write(k, 0, k.size); write(out, value) }
            }
            else -> throw CborException("Cannot encode ${v.javaClass}")
        }
    }

    /** CTAP2 canonical order: major type, then length, then bytes. */
    private fun compareKeys(a: ByteArray, b: ByteArray): Int {
        val major = ((a[0].toInt() and 0xFF) shr 5) - ((b[0].toInt() and 0xFF) shr 5)
        if (major != 0) return major
        if (a.size != b.size) return a.size - b.size
        for (i in a.indices) {
            val d = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
            if (d != 0) return d
        }
        return 0
    }

    private fun head(out: ByteArrayOutputStream, major: Int, n: Long) {
        val m = major shl 5
        val bytes = when {
            n < 24 -> { out.write(m or n.toInt()); return }
            n < 0x100 -> { out.write(m or 24); 1 }
            n < 0x10000 -> { out.write(m or 25); 2 }
            n < 0x100000000L -> { out.write(m or 26); 4 }
            else -> { out.write(m or 27); 8 }
        }
        for (i in bytes - 1 downTo 0) out.write((n ushr (8 * i)).toInt() and 0xFF)
    }

    fun decode(data: ByteArray): Any? {
        val r = Reader(data)
        val v = r.read(0)
        if (r.pos != data.size) throw CborException("Trailing data")
        return v
    }

    private class Reader(val d: ByteArray) {
        var pos = 0

        fun read(depth: Int): Any? {
            if (depth > MAX_DEPTH) throw CborException("Nested too deeply")
            val b = byte()
            val major = b shr 5
            val info = b and 0x1F
            if (major == 7) return when (info) {
                20 -> false
                21 -> true
                22 -> null
                else -> throw CborException("Unsupported simple value")
            }
            val n = argument(info)
            return when (major) {
                0 -> n
                1 -> -1 - n
                2 -> bytes(n)
                3 -> text(bytes(n))
                4 -> { count(n); List(n.toInt()) { read(depth + 1) } }
                5 -> {
                    count(n)
                    val m = LinkedHashMap<Any, Any?>()
                    repeat(n.toInt()) {
                        val k = read(depth + 1)
                        if (k !is Long && k !is String) throw CborException("Unsupported map key")
                        if (m.containsKey(k)) throw CborException("Duplicate map key")
                        m[k] = read(depth + 1)
                    }
                    m
                }
                else -> throw CborException("Unsupported type")
            }
        }

        private fun byte(): Int {
            if (pos >= d.size) throw CborException("Truncated")
            return d[pos++].toInt() and 0xFF
        }

        private fun argument(info: Int): Long {
            val len = when (info) { in 0..23 -> return info.toLong(); 24 -> 1; 25 -> 2; 26 -> 4; 27 -> 8; else -> throw CborException("Bad length") }
            var n = 0L
            repeat(len) { n = (n shl 8) or byte().toLong() }
            if (n < 0) throw CborException("Number too large")
            return n
        }

        // Every element takes at least one byte, so a larger count is certainly bogus.
        private fun count(n: Long) { if (n > d.size - pos) throw CborException("Truncated") }

        private fun bytes(n: Long): ByteArray {
            count(n)
            return d.copyOfRange(pos, pos + n.toInt()).also { pos += n.toInt() }
        }

        private fun text(b: ByteArray): String = try {
            Charsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(b)).toString()
        } catch (e: java.nio.charset.CharacterCodingException) {
            throw CborException("Invalid UTF-8")
        }
    }
}

fun Any?.asMap(): Map<*, *> = this as? Map<*, *> ?: throw CborException("Expected a map")
fun Map<*, *>.bytes(k: Any): ByteArray = this[k] as? ByteArray ?: throw CborException("Missing bytes $k")
fun Map<*, *>.text(k: Any): String = this[k] as? String ?: throw CborException("Missing text $k")
fun Map<*, *>.long(k: Any): Long = this[k] as? Long ?: throw CborException("Missing number $k")
