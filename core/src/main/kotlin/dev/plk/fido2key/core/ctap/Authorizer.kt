package dev.plk.fido2key.core.ctap

import java.util.concurrent.CopyOnWriteArrayList

/** Lets the computer (or a lost connection) withdraw a request that is waiting for the user. */
class CancelSignal {
    @Volatile var isCancelled = false
        private set
    private val listeners = CopyOnWriteArrayList<() -> Unit>()

    fun cancel() {
        if (isCancelled) return
        isCancelled = true
        listeners.forEach { it() }
    }

    fun onCancel(block: () -> Unit) {
        listeners += block
        if (isCancelled) block()
    }
}

enum class RequestKind { REGISTER, SIGN_IN, IDENTIFY }

/** What the user is asked to approve. [rpId] is the site's domain, as reported by the computer. */
data class AuthRequest(val kind: RequestKind, val rpId: String?, val userName: String? = null)

class CtapException(val code: Int) : Exception("CTAP error 0x%02x".format(code))

/** The transport's way of asking the user. Both calls block, and throw [CtapException] when refused. */
interface Authorizer {
    /** Verifies the user by fingerprint, face or PIN and returns the data key it released. The engine wipes it. */
    fun authorize(request: AuthRequest, cancel: CancelSignal): ByteArray

    /** Confirms only that somebody is there. Nothing is unlocked or signed. */
    fun confirmPresence(request: AuthRequest, cancel: CancelSignal)
}
