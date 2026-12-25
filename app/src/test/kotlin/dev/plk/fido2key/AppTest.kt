package dev.plk.fido2key

import androidx.activity.compose.setContent
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import dev.plk.fido2key.core.ctap.CancelSignal
import dev.plk.fido2key.core.ctap.AuthRequest
import dev.plk.fido2key.core.ctap.CtapException
import dev.plk.fido2key.core.ctap.PromptingAuthorizer
import dev.plk.fido2key.core.ctap.RequestKind
import dev.plk.fido2key.core.key.DeviceSlot
import dev.plk.fido2key.core.key.KeyVault
import dev.plk.fido2key.core.transport.HybridState
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.util.concurrent.CompletableFuture

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [31, 36], qualifiers = "w400dp-h900dp")
class AppTest {
    @get:Rule val ui = createAndroidComposeRule<MainActivity>()
    private val app get() = ui.activity.application as App

    private fun installKey() {
        val k = app.vault.generate("a test passphrase".toCharArray())
        app.vault.install(k, DeviceSlot("none", ByteArray(12), ByteArray(48)), replace = false)
        app.refresh()
        ui.waitForIdle()
    }

    @Test fun threeButtonsOpenTheirScreens() {
        for (name in listOf("Connect", "Authenticate", "Settings")) {
            ui.onNodeWithText(name).assertIsEnabled().performClick()
            ui.onNodeWithText("Back").performClick()
        }
        ui.onNodeWithText("No key yet").assertExists()
    }

    @Test fun generateIsOnAndBackupOffWithoutAKey() {
        ui.onNodeWithText("Settings").performClick()
        ui.onNodeWithText("Generate key").assertIsEnabled()
        ui.onNodeWithText("Back up key").assertIsNotEnabled()
    }

    // Tested outside its dialog: under Robolectric any text field inside a dialog never becomes idle.
    @Test fun passphraseMustBeLongAndTypedTwice() {
        var valid: String? = null
        ui.activityRule.scenario.onActivity { it.setContent { NewPassphraseForm { p -> valid = p } } }
        ui.onNodeWithText("Passphrase").performTextInput("short")
        ui.onNodeWithText("Repeat passphrase").performTextInput("short")
        assertNull(valid)
        ui.onNodeWithText("Passphrase").performTextReplacement("long enough phrase")
        assertNull(valid)
        ui.onNodeWithText("Repeat passphrase").performTextReplacement("long enough phrase")
        assertEquals("long enough phrase", valid)
    }

    @Test fun generateIsOffWhenAKeyExists() {
        installKey()
        ui.onNodeWithText("Key not backed up").assertExists()
        ui.onNodeWithText("Settings").performClick()
        ui.onNodeWithText("Generate key").assertIsNotEnabled()
        ui.onNodeWithText("Restore key").performClick()
        ui.onNodeWithText("Replace the current key?").assertExists()
    }

    @Test fun oneChangedByteBlocksTheKey() {
        installKey()
        val f = File(app.filesDir, "key/fido2key.img")
        f.writeBytes(f.readBytes().also { it[100] = (it[100].toInt() xor 1).toByte() })
        app.refresh()
        ui.onNodeWithText("Key blocked").assertExists()
        ui.onNodeWithText("Authenticate").performClick()
        ui.onNodeWithText("Hold the phone", substring = true).assertDoesNotExist()
        ui.onNodeWithText("Key blocked").assertExists()
        ui.onNodeWithText("Back").performClick()
        ui.onNodeWithText("Settings").performClick()
        ui.onNodeWithText("Generate key").assertIsNotEnabled()
    }

    @Test fun wrongQrCodeIsExplained() {
        installKey()
        ui.onNodeWithText("Authenticate").performClick()
        ui.runOnUiThread { app.qr.start("https://example.com") }
        ui.onNodeWithText("QR sign-in stopped").assertExists()
        ui.onNodeWithText("Scan QR code").assertIsEnabled()
    }

    @Test fun qrSignInShowsProgressAndCanBeCancelled() {
        installKey()
        ui.onNodeWithText("Authenticate").performClick()
        ui.runOnUiThread { app.qr.state.value = HybridState.FindingComputer }
        ui.onNodeWithText("Waiting for the computer", substring = true).assertExists()
        ui.onNodeWithText("Scan QR code").assertDoesNotExist()
        ui.onNodeWithText("Cancel QR sign-in").performScrollTo().performClick()
        ui.onNodeWithText("Scan QR code").assertExists()
        assertNull(app.qr.state.value)
    }

    @Test fun requestShowsTheSiteAndCanBeDenied() {
        val pending = app.pending
        val auth = PromptingAuthorizer { pending.value = it }
        val result = CompletableFuture.supplyAsync {
            runCatching { auth.authorize(AuthRequest(RequestKind.SIGN_IN, "example.com"), CancelSignal()) }
        }
        ui.waitUntil(5_000) { pending.value != null }
        ui.onNodeWithText("example.com").assertExists()
        ui.onNodeWithText("Deny").performClick()
        assertTrue(result.get().exceptionOrNull() is CtapException)
    }
}
