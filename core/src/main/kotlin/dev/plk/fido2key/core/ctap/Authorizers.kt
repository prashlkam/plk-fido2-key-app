package dev.plk.fido2key.core.ctap

import dev.plk.fido2key.core.key.wipe
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/** A request waiting on the phone's screen. Exactly one of [approve], [confirm], [deny] or a cancel wins. */
class PendingRequest internal constructor(val request: AuthRequest, val needsVerification: Boolean, val cancel: CancelSignal) {
    internal val answer = CompletableFuture<ByteArray>()

    /** Hands over the data key released by user verification. It is wiped here if the request is already over. */
    fun approve(dek: ByteArray) { if (!needsVerification || !answer.complete(dek)) dek.wipe() }
    fun confirm() { if (!needsVerification) answer.complete(ByteArray(0)) }
    fun deny() { answer.completeExceptionally(CtapException(CtapStatus.OPERATION_DENIED)) }
}

/** Bluetooth: the request comes first, then the user decides. [show] gets the request, and null once it's over. */
class PromptingAuthorizer(private val timeoutMs: Long = 60_000, private val show: (PendingRequest?) -> Unit) : Authorizer {
    override fun authorize(request: AuthRequest, cancel: CancelSignal) = ask(PendingRequest(request, true, cancel))
    override fun confirmPresence(request: AuthRequest, cancel: CancelSignal) { ask(PendingRequest(request, false, cancel)) }

    private fun ask(p: PendingRequest): ByteArray {
        p.cancel.onCancel { p.answer.completeExceptionally(CtapException(CtapStatus.KEEPALIVE_CANCEL)) }
        show(p)
        try {
            return p.answer.get(timeoutMs, TimeUnit.MILLISECONDS)
        } catch (e: TimeoutException) {
            // Losing this race means the user approved at the last moment; that key must not linger.
            if (!p.answer.completeExceptionally(e)) runCatching { p.answer.get().wipe() }
            p.cancel.cancel()
            throw CtapException(CtapStatus.USER_ACTION_TIMEOUT)
        } catch (e: ExecutionException) {
            throw e.cause ?: e
        } finally {
            show(null)
        }
    }
}

/** NFC: the user approves first, which allows exactly one request within [validMs]. */
class SingleUseGrant(private val validMs: Long = 60_000, private val clock: () -> Long = System::nanoTime) : Authorizer {
    private var dek: ByteArray? = null
    private var since = 0L

    @Synchronized fun arm(key: ByteArray) { clear(); dek = key; since = clock() }
    @Synchronized fun clear() { dek?.wipe(); dek = null }

    /** Milliseconds left, or 0 when nothing is approved. */
    @Synchronized fun remaining(): Long {
        if (dek == null) return 0
        val left = validMs - TimeUnit.NANOSECONDS.toMillis(clock() - since)
        if (left <= 0) clear()
        return maxOf(left, 0)
    }

    @Synchronized override fun authorize(request: AuthRequest, cancel: CancelSignal): ByteArray {
        if (remaining() == 0L) throw CtapException(CtapStatus.OPERATION_DENIED)
        return dek!!.also { dek = null }
    }

    override fun confirmPresence(request: AuthRequest, cancel: CancelSignal) {
        if (remaining() == 0L) throw CtapException(CtapStatus.OPERATION_DENIED)
    }
}
