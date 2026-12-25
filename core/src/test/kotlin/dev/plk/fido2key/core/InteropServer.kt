package dev.plk.fido2key.core

import dev.plk.fido2key.core.ctap.*
import dev.plk.fido2key.core.key.*
import dev.plk.fido2key.core.transport.CtapHid
import dev.plk.fido2key.core.transport.CtapNfc
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.Files

/**
 * Exposes the real engine and transports on a local socket so interop/test_interop.py can drive them with
 * python-fido2. Messages are a type byte, a 4-byte length and data: H = HID report, N = NFC APDU, C = control.
 */
fun main() {
    val dir = Files.createTempDirectory("plk-interop").toFile()
    val vault = KeyVault(dir, FAST_KDF)
    var dek = ByteArray(0)
    var mode = "approve"
    var prompts = 0
    var backedUp = -1L
    val auth = object : Authorizer {
        fun decide(cancel: CancelSignal) {
            prompts++
            when (mode) {
                "deny" -> throw CtapException(CtapStatus.OPERATION_DENIED)
                "wait" -> { while (!cancel.isCancelled) Thread.sleep(10); throw CtapException(CtapStatus.KEEPALIVE_CANCEL) }
                "slow" -> Thread.sleep(700)
            }
        }
        override fun authorize(request: AuthRequest, cancel: CancelSignal): ByteArray { decide(cancel); return dek.copyOf() }
        override fun confirmPresence(request: AuthRequest, cancel: CancelSignal) = decide(cancel)
    }
    val server = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
    println("PORT ${server.localPort}")
    System.out.flush()
    val socket = server.accept()
    val input = DataInputStream(socket.getInputStream())
    val output = DataOutputStream(socket.getOutputStream())
    fun reply(type: Char, data: ByteArray) = synchronized(output) {
        output.writeByte(type.code); output.writeInt(data.size); output.write(data); output.flush()
    }
    val hid = CtapHid(CtapHid.BLUETOOTH_REPORT_SIZE, { reply('H', it) }, Ctap2(vault, auth, { backedUp })::handle)
    val nfcEngine = Ctap2(vault, auth, { backedUp })
    val nfc = CtapNfc { nfcEngine.handle(it) }
    while (true) {
        val type = input.read()
        if (type < 0) break
        val data = ByteArray(input.readInt()).also(input::readFully)
        when (type.toChar()) {
            'H' -> hid.onReport(data)
            'N' -> reply('N', nfc.process(data))
            'C' -> {
                val cmd = String(data)
                val image = File(dir, KeyFileStore.IMAGE)
                val result = when (cmd) {
                    "generate" -> { val k = vault.generate(PASS.toCharArray()); vault.install(k, slot(), false); dek = k.dek; "ok" }
                    "prompts" -> prompts.toString()
                    "backedup" -> { backedUp = vault.header().generation; "ok" }
                    "tamper" -> { val b = image.readBytes(); b[b.size / 2] = (b[b.size / 2].toInt() xor 1).toByte(); image.writeBytes(b); "ok" }
                    "restore" -> { // simulate a reinstall from the last good files
                        val files = KeyFiles(image.readBytes(), File(dir, KeyFileStore.CHECKSUM).readBytes())
                        val k = vault.openBackup(files, PASS.toCharArray()); vault.install(k, slot(), true); dek = k.dek; "ok"
                    }
                    else -> { mode = cmd; "ok" }
                }
                reply('C', result.toByteArray())
            }
        }
    }
    hid.close()
    dir.deleteRecursively()
}
