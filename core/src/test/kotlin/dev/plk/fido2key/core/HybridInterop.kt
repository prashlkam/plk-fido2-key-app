package dev.plk.fido2key.core

import dev.plk.fido2key.core.ctap.*
import dev.plk.fido2key.core.key.KeyVault
import dev.plk.fido2key.core.transport.HybridQr
import dev.plk.fido2key.core.transport.HybridSession
import dev.plk.fido2key.core.transport.HybridState
import java.io.Closeable
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.file.Files
import java.util.Timer
import kotlin.concurrent.fixedRateTimer
import kotlin.concurrent.schedule
import kotlin.system.exitProcess

/**
 * For interop/hybrid.sh: starts webauthn-rs as the computer, "scans" the QR code address it prints for a registration
 * and then a sign-in, and approves both with a throwaway key.
 */
fun main(args: Array<String>) {
    val port = System.getenv("ADVERT_PORT").toInt()
    val dir = Files.createTempDirectory("plk-hybrid").toFile()
    val vault = KeyVault(dir, FAST_KDF)
    val key = vault.generate(PASS.toCharArray()).also { vault.install(it, slot(), false) }
    val auth = object : Authorizer {
        override fun authorize(request: AuthRequest, cancel: CancelSignal): ByteArray {
            println("phone: approved ${request.kind} for ${request.rpId}")
            return key.dek.copyOf()
        }
        override fun confirmPresence(request: AuthRequest, cancel: CancelSignal) {}
    }
    val computer = ProcessBuilder(args[0], "--verification-policy", "required", "cable").redirectErrorStream(true).start()
    var accepted = false
    var broken = false
    val watchdog = Timer(true).apply { schedule(60_000) { computer.destroy() } }
    try {
        computer.outputStream.apply { write('\n'.code); flush() } // it waits for Enter between the two steps
        var scans = 0
        for (line in computer.inputStream.bufferedReader().lineSequence()) {
            println("computer: ${line.take(160)}")
            if (line.startsWith("FIDO:/") && scans++ < 2) {
                HybridSession(HybridQr.parse(line.trim()), { b, _ -> broadcast(b, port) }, Ctap2(vault, auth)::handle) {
                    println("phone: $it")
                    if (it is HybridState.Failed) { broken = true; computer.destroy() }
                }.start()
            }
            if ("RP auth success" in line) { accepted = true; break }
        }
    } finally {
        watchdog.cancel()
        computer.destroy()
        dir.deleteRecursively()
    }
    println(if (accepted && !broken) "QR registration and sign-in passed" else "FAILED")
    exitProcess(if (accepted && !broken) 0 else 1)
}

private fun broadcast(b: ByteArray, port: Int): Closeable {
    val socket = DatagramSocket()
    val timer: Timer = fixedRateTimer(period = 100) {
        runCatching { socket.send(DatagramPacket(b, b.size, InetAddress.getLoopbackAddress(), port)) }
    }
    return Closeable { timer.cancel(); socket.close() }
}
