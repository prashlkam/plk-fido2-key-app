package dev.plk.fido2key.core

import dev.plk.fido2key.core.cbor.Cbor
import dev.plk.fido2key.core.cbor.asMap
import dev.plk.fido2key.core.cbor.bytes
import dev.plk.fido2key.core.ctap.CancelSignal
import dev.plk.fido2key.core.key.Crypto
import dev.plk.fido2key.core.key.hex
import dev.plk.fido2key.core.transport.*
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.io.Closeable
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit.SECONDS
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/** The QR transport against a small computer written here. interop/hybrid.sh tests it against webauthn-rs. */
class HybridTest {
    private val identity = Crypto.ephemeralKey()
    private val secret = Crypto.randomBytes(16)
    private val server = MockWebServer()
    private val incoming = LinkedBlockingQueue<ByteArray>()
    private val states = LinkedBlockingQueue<HybridState>()
    private val adverts = LinkedBlockingQueue<ByteArray>()
    private val requests = AtomicInteger()
    private val broadcasting = AtomicInteger()
    private lateinit var tunnel: WebSocket
    private var handler: (ByteArray, CancelSignal) -> ByteArray = { m, _ -> byteArrayOf(0) + m }
    private var session: HybridSession? = null

    @Before fun setUp() = server.start()
    @After fun tearDown() { session?.close(); server.close() }

    private fun code(vararg extra: Pair<Long, Any?>): String {
        val point = Crypto.encodePoint(identity.public)
        val compressed = byteArrayOf(if (point[64].toInt() and 1 == 0) 2 else 3) + point.copyOfRange(1, 33)
        return "FIDO:/" + digits(Cbor.encode(mapOf(0L to compressed, 1L to secret, 2L to 2, 3L to 1766000000L, 4L to false, 5L to "ga") + extra))
    }

    private fun digits(b: ByteArray) = b.toList().chunked(7).joinToString("") { c ->
        c.foldRight(0L) { x, n -> (n shl 8) or (x.toLong() and 0xFF) }.toString().padStart(listOf(0, 3, 5, 8, 10, 13, 15, 17)[c.size], '0')
    }

    private fun scan(timeoutMs: Long = 10_000, routing: String? = "0a0B0c") {
        val listener = object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) { tunnel = webSocket }
            override fun onMessage(webSocket: WebSocket, bytes: ByteString) { incoming += bytes.toByteArray() }
            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) { webSocket.close(code, null) }
        }
        val response = MockResponse.Builder().webSocketUpgrade(listener).addHeader("Sec-WebSocket-Protocol", "fido.cable")
        routing?.let { response.addHeader("X-caBLE-Routing-ID", it) }
        server.enqueue(response.build())
        session = HybridSession(
            HybridQr.parse(code()),
            { b, _ -> broadcasting.incrementAndGet(); adverts += b; Closeable { broadcasting.decrementAndGet() } },
            { m, c -> if (m[0].toInt() == 4) byteArrayOf(0) + Cbor.encode(mapOf(1L to listOf("FIDO_2_0"))) else { requests.incrementAndGet(); handler(m, c) } },
            server.url("/").toString().trimEnd('/'), timeoutMs,
        ) { states += it }.also { it.start() }
    }

    private fun expect(s: HybridState) = assertEquals(s, states.poll(5, SECONDS))
    private fun expectFailure() = (states.poll(5, SECONDS) as? HybridState.Failed)?.reason ?: fail("no failure").toString()
    private fun next() = incoming.poll(5, SECONDS) ?: error("nothing arrived")

    /** What a computer does with a received broadcast. */
    private fun openAdvert(b: ByteArray): ByteArray {
        assertEquals(20, b.size)
        val key = Crypto.hkdf(secret, ByteArray(32), byteArrayOf(1, 0, 0, 0), 64)
        assertArrayEquals(Crypto.hmac(key.copyOfRange(32, 64), b.copyOf(16)).copyOf(4), b.copyOfRange(16, 20))
        return Cipher.getInstance("AES/ECB/NoPadding").run { init(Cipher.DECRYPT_MODE, SecretKeySpec(key, 0, 32, "AES")); doFinal(b, 0, 16) }
    }

    /** Sends the first handshake message and returns a function that finishes it. */
    private fun shakeHands(advert: ByteArray): () -> HybridCipher {
        val psk = Crypto.hkdf(secret, advert, byteArrayOf(3, 0, 0, 0), 32)
        var ck = "Noise_KNpsk0_P256_AESGCM_SHA256".toByteArray() + 0
        var h = ck
        var k = ByteArray(0)
        fun hash(d: ByteArray) { h = Crypto.sha256(h, d) }
        fun key(d: ByteArray) { val o = Crypto.hkdf(d, ck, ByteArray(0), 64); ck = o.copyOf(32); k = o.copyOfRange(32, 64) }
        hash(byteArrayOf(1)); hash(Crypto.encodePoint(identity.public))
        val o = Crypto.hkdf(psk, ck, ByteArray(0), 96); ck = o.copyOf(32); hash(o.copyOfRange(32, 64)); k = o.copyOfRange(64, 96)
        val e = Crypto.ephemeralKey()
        val point = Crypto.encodePoint(e.public)
        hash(point); key(point)
        val tag = Crypto.seal(k, ByteArray(12), h, ByteArray(0)); hash(tag)
        tunnel.send((point + tag).toByteString())
        return {
            val reply = next()
            val theirs = reply.copyOf(65)
            val pub = Crypto.decodePoint(theirs)
            hash(theirs); key(theirs); key(Crypto.ecdh(e.private, pub)); key(Crypto.ecdh(identity.private, pub))
            Crypto.open(k, ByteArray(12), h, reply.copyOfRange(65, reply.size))
            val s = Crypto.hkdf(ByteArray(0), ck, ByteArray(0), 64)
            HybridCipher(readKey = s.copyOfRange(32, 64), writeKey = s.copyOf(32))
        }
    }

    private fun connect(): HybridCipher {
        scan()
        expect(HybridState.Connecting)
        expect(HybridState.FindingComputer)
        val c = shakeHands(openAdvert(adverts.poll(5, SECONDS)!!))()
        val info = Cbor.decode(Cbor.decode(c.open(next())).asMap().bytes(1L)).asMap()
        assertEquals(listOf("FIDO_2_0"), info[1L])
        expect(HybridState.Connected)
        assertEquals(0, broadcasting.get())
        return c
    }

    private fun HybridCipher.send(vararg m: Byte) = tunnel.send(seal(m).toByteString())

    @Test fun signsInAndEnds() {
        val c = connect()
        val path = server.takeRequest().url.encodedPath
        assertEquals("/cable/new/" + Crypto.hkdf(secret, ByteArray(32), byteArrayOf(2, 0, 0, 0), 16).hex(), path)
        for (i in 1..3) { // several commands, and every padding length class
            val body = ByteArray(29 + i) { 7 }
            c.send(1, 2, *body)
            assertArrayEquals(byteArrayOf(1, 0, 2) + body, c.open(next()))
        }
        c.send(0)
        expect(HybridState.Done)
        assertEquals(3, requests.get())
    }

    @Test fun advertCarriesTheRoutingId() {
        scan()
        val a = openAdvert(adverts.poll(5, SECONDS)!!)
        assertEquals(0, a[0].toInt())
        assertArrayEquals(byteArrayOf(10, 11, 12, 0, 0), a.copyOfRange(11, 16))
    }

    @Test fun computerThatDidNotHearTheBroadcastIsRefused() {
        scan()
        expect(HybridState.Connecting); expect(HybridState.FindingComputer)
        val a = openAdvert(adverts.poll(5, SECONDS)!!)
        a[1] = (a[1].toInt() xor 1).toByte()
        shakeHands(a)
        expectFailure()
        assertEquals(0, requests.get())
        assertEquals(0, broadcasting.get())
        assertNull(incoming.poll(200, java.util.concurrent.TimeUnit.MILLISECONDS))
    }

    @Test fun changedMessageEndsTheSession() {
        val c = connect()
        val m = c.seal(byteArrayOf(1, 2))
        m[3] = (m[3].toInt() xor 1).toByte()
        tunnel.send(m.toByteString())
        expectFailure()
        assertEquals(0, requests.get())
    }

    @Test fun lostConnectionWithdrawsTheRequest() {
        val waiting = LinkedBlockingQueue<CancelSignal>()
        handler = { _, cancel -> waiting += cancel; while (!cancel.isCancelled) Thread.sleep(5); byteArrayOf(0x2D) }
        val c = connect()
        c.send(1, 2)
        val cancel = waiting.poll(5, SECONDS)!!
        assertFalse(cancel.isCancelled)
        tunnel.close(1000, null)
        expect(HybridState.Done)
        assertTrue(cancel.isCancelled)
    }

    @Test fun silentComputerTimesOutAndStopsTheBroadcast() {
        scan(timeoutMs = 200)
        expect(HybridState.Connecting); expect(HybridState.FindingComputer)
        assertTrue(expectFailure().contains("didn't answer"))
        assertEquals(0, broadcasting.get())
    }

    @Test fun badTunnelServerAnswerIsReported() {
        scan(routing = null)
        expect(HybridState.Connecting)
        expectFailure()
        assertEquals(0, adverts.size)
    }

    @Test fun codesAreChecked() {
        HybridQr.parse(code(65535L to 0)) // unknown fields are allowed
        HybridQr.parse(code().replace("FIDO", "fido"))
        val good = code()
        for (bad in listOf("", "https://example.com", "FIDO:/", "FIDO:/12", good.dropLast(1), good.replaceRange(8, 9, "x"),
            code(1L to ByteArray(15)), code(0L to ByteArray(33) { 5 }), code(0L to byteArrayOf(0)), code(5L to "dcp"))) {
            assertThrows(bad, NotAPasskeyCode::class.java) { HybridQr.parse(bad) }
        }
    }

    @Test fun digitsMatchTheSpecification() {
        assertArrayEquals(byteArrayOf(-1, -1, -1, -1, -1, -1, -1, 1), HybridQr.digitsToBytes("72057594037927935" + "001"))
        assertThrows(IllegalArgumentException::class.java) { HybridQr.digitsToBytes("256") }
    }
}
