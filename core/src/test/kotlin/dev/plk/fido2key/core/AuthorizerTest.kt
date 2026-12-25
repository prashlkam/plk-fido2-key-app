package dev.plk.fido2key.core

import dev.plk.fido2key.core.ctap.*
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

class AuthorizerTest {
    private val request = AuthRequest(RequestKind.SIGN_IN, "example.com")
    private fun key() = ByteArray(32) { 7 }
    private fun code(block: () -> Unit) = assertThrows(CtapException::class.java) { block() }.code

    @Test fun grantWorksOnce() {
        val g = SingleUseGrant()
        assertEquals(CtapStatus.OPERATION_DENIED, code { g.authorize(request, CancelSignal()) })
        g.arm(key())
        assertArrayEquals(key(), g.authorize(request, CancelSignal()))
        assertEquals(CtapStatus.OPERATION_DENIED, code { g.authorize(request, CancelSignal()) })
    }

    @Test fun grantExpiresAndIsWiped() {
        var now = 0L
        val g = SingleUseGrant(60_000) { now }
        val k = key()
        g.arm(k)
        now = TimeUnit.SECONDS.toNanos(59)
        assertTrue(g.remaining() > 0)
        now = TimeUnit.SECONDS.toNanos(60)
        assertEquals(CtapStatus.OPERATION_DENIED, code { g.authorize(request, CancelSignal()) })
        assertTrue(k.all { it == 0.toByte() })
    }

    @Test fun promptOutcomes() {
        fun ask(act: (PendingRequest) -> Unit) = PromptingAuthorizer(300) { p -> if (p != null) thread { act(p) } }.authorize(request, CancelSignal())
        assertArrayEquals(key(), ask { it.approve(key()) })
        assertEquals(CtapStatus.OPERATION_DENIED, code { ask { it.deny() } })
        assertEquals(CtapStatus.KEEPALIVE_CANCEL, code { ask { it.cancel.cancel() } })
        assertEquals(CtapStatus.USER_ACTION_TIMEOUT, code { ask { } })
        // A mere tap can't stand in for verification.
        assertEquals(CtapStatus.USER_ACTION_TIMEOUT, code { ask { it.confirm() } })
    }

    @Test fun lateApprovalIsWiped() {
        val k = key()
        var pending: PendingRequest? = null
        code { PromptingAuthorizer(50) { if (it != null) pending = it }.authorize(request, CancelSignal()) }
        pending!!.approve(k)
        assertTrue(k.all { it == 0.toByte() })
    }
}
