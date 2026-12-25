package dev.plk.fido2key

import android.annotation.SuppressLint
import androidx.activity.compose.LocalActivity
import android.view.WindowManager
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.plk.fido2key.core.ctap.PendingRequest
import dev.plk.fido2key.core.key.KeyVault
import dev.plk.fido2key.core.transport.HybridState
import java.text.DateFormat
import java.util.Date

enum class Screen(val title: String) { HOME("FIDO2 Key"), CONNECT("Connect"), AUTHENTICATE("Authenticate"), SETTINGS("Settings") }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppUi(app: App, actions: MainActivity) {
    val context = LocalContext.current
    MaterialTheme(if (isSystemInDarkTheme()) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)) {
        var screen by rememberSaveable { mutableStateOf(Screen.HOME) }
        val key by app.keyState.collectAsStateWithLifecycle()
        BackHandler(screen != Screen.HOME) { screen = Screen.HOME }
        Scaffold(topBar = {
            TopAppBar(
                title = { Text(screen.title) },
                navigationIcon = { if (screen != Screen.HOME) TextButton({ screen = Screen.HOME }) { Text("Back") } },
            )
        }) { padding ->
            Column(
                Modifier.padding(padding).fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                when (screen) {
                    Screen.HOME -> Home(key) { screen = it }
                    Screen.CONNECT -> Connect(app, actions) { screen = Screen.AUTHENTICATE }
                    Screen.AUTHENTICATE -> Authenticate(app, actions, key)
                    Screen.SETTINGS -> Settings(actions, key)
                }
            }
        }
        Dialogs(app, actions, key)
    }
}

@Composable
private fun Home(key: KeyState, open: (Screen) -> Unit) {
    KeyStatus(key)
    Spacer(Modifier.height(8.dp))
    BigButton("Connect") { open(Screen.CONNECT) }
    BigButton("Authenticate") { open(Screen.AUTHENTICATE) }
    BigButton("Settings") { open(Screen.SETTINGS) }
}

@Composable
private fun BigButton(text: String, enabled: Boolean = true, onClick: () -> Unit) =
    Button(onClick, Modifier.fillMaxWidth().heightIn(min = 64.dp), enabled) { Text(text, style = MaterialTheme.typography.titleMedium) }

@Composable
private fun KeyStatus(key: KeyState) {
    when (key) {
        KeyState.None -> Notice("No key yet", "Generate one in Settings, or restore a backup.")
        is KeyState.Damaged -> Notice("Key blocked", "${key.reason}. Restore a backup in Settings.", warning = true)
        is KeyState.Ready -> {
            val count = if (key.passkeys == 1) "1 passkey" else "${key.passkeys} passkeys"
            when {
                key.backedUp -> Notice("Key ready", "$count, all backed up.")
                key.everBackedUp -> Notice("New passkeys aren't backed up", "$count on this phone. Back up in Settings, or they are lost with the phone.", warning = true)
                else -> Notice("Key not backed up", "$count on this phone. Without a backup, losing the phone means losing the key.", warning = true)
            }
        }
    }
}

@Composable
private fun Notice(title: String, text: String, warning: Boolean = false) {
    val colors = MaterialTheme.colorScheme
    Card(
        Modifier.fillMaxWidth(),
        colors = if (warning) CardDefaults.cardColors(colors.errorContainer, colors.onErrorContainer) else CardDefaults.cardColors(),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            Text(text)
        }
    }
}

@SuppressLint("MissingPermission")
@Composable
private fun Connect(app: App, actions: MainActivity, authenticate: () -> Unit) {
    val state by app.bluetooth.state.collectAsStateWithLifecycle()
    val nfc by actions.nfcStatus.collectAsStateWithLifecycle()

    Text("Bluetooth", style = MaterialTheme.typography.titleLarge)
    when (val s = state) {
        BluetoothState.Off -> {
            Text("The phone appears to your computer as a security key.")
            BigButton("Use Bluetooth") { actions.startBluetooth() }
        }
        BluetoothState.Starting -> Row(verticalAlignment = Alignment.CenterVertically) {
            CircularProgressIndicator(Modifier.size(24.dp)); Spacer(Modifier.width(12.dp)); Text("Starting…")
        }
        is BluetoothState.Unavailable -> {
            Notice("Bluetooth key unavailable", s.reason, warning = true)
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedButton({ actions.turnOnBluetooth() }) { Text("Turn on Bluetooth") }
                OutlinedButton({ actions.startBluetooth() }) { Text("Try again") }
            }
        }
        BluetoothState.Ready -> {
            Notice("Ready to connect", "Reconnect to a paired computer, or pair a new one from the computer's Bluetooth settings.")
            app.bluetooth.pairedDevices().forEach { d ->
                OutlinedButton({ actions.connect(d) }, Modifier.fillMaxWidth()) { Text("Connect to ${d.name ?: d.address}") }
            }
            BigButton("Pair a new computer") { actions.makeDiscoverable() }
        }
        is BluetoothState.Connecting -> Notice("Connecting", "Waiting for ${s.name}…")
        is BluetoothState.Connected -> {
            KeepScreenOn()
            Notice("Connected to ${s.name}", "Start signing in on the computer and choose the security key option. Keep this app open.")
        }
    }
    if (state != BluetoothState.Off && state !is BluetoothState.Unavailable) TextButton({ actions.stopBluetooth() }) { Text("Stop Bluetooth key") }

    HorizontalDivider()
    Text("NFC", style = MaterialTheme.typography.titleLarge)
    when (nfc) {
        NfcStatus.UNSUPPORTED -> Text("This phone can't act as an NFC card.")
        NfcStatus.OFF -> Text("NFC is off. Turn it on in the phone's settings.")
        NfcStatus.ON -> {
            Text("Approve on the phone first, then hold it to the computer's NFC reader.")
            BigButton("Use NFC", onClick = authenticate)
        }
    }
}

@Composable
private fun Authenticate(app: App, actions: MainActivity, key: KeyState) {
    val bluetooth by app.bluetooth.state.collectAsStateWithLifecycle()
    val nfc by actions.nfcStatus.collectAsStateWithLifecycle()
    val seconds by actions.nfcSecondsLeft.collectAsStateWithLifecycle()
    val last by app.lastResult.collectAsStateWithLifecycle()

    if (key !is KeyState.Ready) return KeyStatus(key)
    last?.let { Notice("Last request", it) }

    Text("QR code", style = MaterialTheme.typography.titleLarge)
    QrSection(app, actions)

    HorizontalDivider()

    Text("Bluetooth", style = MaterialTheme.typography.titleLarge)
    when (val s = bluetooth) {
        is BluetoothState.Connected -> { KeepScreenOn(); Text("Connected to ${s.name}. Requests appear here for you to approve.") }
        else -> Text("Not connected. Open Connect first.")
    }

    HorizontalDivider()
    Text("NFC", style = MaterialTheme.typography.titleLarge)
    if (seconds > 0) {
        KeepScreenOn()
        Notice("Hold the phone to the reader", "Approved for one request. $seconds seconds left.")
        OutlinedButton({ actions.cancelNfc() }) { Text("Cancel") }
    } else {
        Text(
            when (nfc) {
                NfcStatus.ON -> "Approves the next request from the reader, whichever site it is for."
                NfcStatus.OFF -> "NFC is off. Turn it on in the phone's settings."
                NfcStatus.UNSUPPORTED -> "This phone can't act as an NFC card."
            },
        )
        BigButton("Authenticate", nfc == NfcStatus.ON) { actions.approveForNfc() }
    }
}

@Composable
private fun QrSection(app: App, actions: MainActivity) {
    val state by app.qr.state.collectAsStateWithLifecycle()
    val step = when (val s = state) {
        HybridState.Connecting -> "Connecting over the internet…"
        HybridState.FindingComputer -> "Waiting for the computer to notice this phone. Keep it close."
        HybridState.Connected -> "Connected to the computer. Its request appears here for you to approve."
        is HybridState.Failed -> { Notice("QR sign-in stopped", s.reason, warning = true); null }
        HybridState.Done, null -> null
    }
    if (step == null) {
        Text("On the computer, choose to use a phone or another device, then scan the code it shows. Both need internet and Bluetooth, but no pairing.")
        BigButton("Scan QR code") { actions.scanQr() }
    } else {
        KeepScreenOn()
        Row(verticalAlignment = Alignment.CenterVertically) {
            CircularProgressIndicator(Modifier.size(24.dp)); Spacer(Modifier.width(12.dp)); Text(step)
        }
        OutlinedButton({ app.qr.stop() }) { Text("Cancel QR sign-in") }
    }
}

@Composable
private fun Settings(actions: MainActivity, key: KeyState) {
    var generating by remember { mutableStateOf(false) }
    var choosing by remember { mutableStateOf<String?>(null) }
    var confirmReplace by remember { mutableStateOf(false) }

    KeyStatus(key)
    if (key is KeyState.Ready && !key.hardware) {
        Notice("Weaker protection", "This phone keeps the unlocking key in software, not in secure hardware.", warning = true)
    }
    BigButton("Generate key", key == KeyState.None) { generating = true }
    if (key != KeyState.None) Text("A key already exists, so generating is turned off.", style = MaterialTheme.typography.bodySmall)
    BigButton("Back up key", key is KeyState.Ready) { choosing = "Back up to" }
    BigButton("Restore key") { if (key == KeyState.None) choosing = "Restore from" else confirmReplace = true }

    if (generating) GenerateDialog({ generating = false }) { generating = false; actions.generate(it) }
    if (confirmReplace) {
        AlertDialog(
            onDismissRequest = { confirmReplace = false },
            title = { Text("Replace the current key?") },
            text = { Text("Restoring replaces the key on this phone. Passkeys that aren't in the backup you choose will be lost.") },
            confirmButton = { TextButton({ confirmReplace = false; choosing = "Restore from" }) { Text("Continue") } },
            dismissButton = { TextButton({ confirmReplace = false }) { Text("Cancel") } },
        )
    }
    choosing?.let { title ->
        AlertDialog(
            onDismissRequest = { choosing = null },
            title = { Text(title) },
            text = {
                Column {
                    Cloud.entries.forEach { c ->
                        TextButton({
                            choosing = null
                            if (title == "Back up to") actions.backUp(c) else actions.findBackups(c)
                        }, Modifier.fillMaxWidth()) { Text(c.label) }
                    }
                }
            },
            confirmButton = {},
            dismissButton = { TextButton({ choosing = null }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun GenerateDialog(dismiss: () -> Unit, generate: (String) -> Unit) {
    var valid by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = dismiss,
        title = { Text("Recovery passphrase") },
        text = { NewPassphraseForm { valid = it } },
        confirmButton = { TextButton({ valid?.let(generate) }, enabled = valid != null) { Text("Generate") } },
        dismissButton = { TextButton(dismiss) { Text("Cancel") } },
    )
}

/** Reports the passphrase once it is long enough and typed twice the same way, and null until then. */
@Composable
internal fun NewPassphraseForm(onChange: (String?) -> Unit) {
    var pass by remember { mutableStateOf("") }
    var again by remember { mutableStateOf("") }
    var suggested by remember { mutableStateOf<String?>(null) }
    fun update(p: String, a: String) {
        pass = p
        again = a
        onChange(p.takeIf { it.length >= KeyVault.MIN_PASSPHRASE && it == a })
    }
    Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("You need this to restore the key on a new phone. It can't be reset. Anyone with your backup and this passphrase can use the key, so make it strong and store it safely.")
        TextButton({ KeyVault.suggestPassphrase().let { suggested = it; update(it, "") } }) { Text("Suggest a strong one") }
        suggested?.let {
            SelectionContainer { Text(it, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.titleMedium) }
            Text("Write it down now, then type it below to confirm.", style = MaterialTheme.typography.bodySmall)
        }
        PassphraseField(pass, "Passphrase") { suggested = null; update(it, again) }
        PassphraseField(again, "Repeat passphrase") { update(pass, it) }
        val hint = when {
            pass.isNotEmpty() && pass.length < KeyVault.MIN_PASSPHRASE -> "Use at least ${KeyVault.MIN_PASSPHRASE} characters."
            again.isNotEmpty() && again != pass -> "The passphrases don't match yet."
            else -> null
        }
        hint?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    }
}

@Composable
private fun PassphraseField(value: String, label: String, onChange: (String) -> Unit) {
    var visible by remember { mutableStateOf(false) }
    OutlinedTextField(
        value, onChange, Modifier.fillMaxWidth(), label = { Text(label) }, singleLine = true,
        visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
        trailingIcon = { TextButton({ visible = !visible }) { Text(if (visible) "Hide" else "Show") } },
    )
}

@Composable
private fun Dialogs(app: App, actions: MainActivity, key: KeyState) {
    val pending by app.pending.collectAsStateWithLifecycle()
    val busy by actions.busy.collectAsStateWithLifecycle()
    val message by actions.message.collectAsStateWithLifecycle()
    val restore by actions.restore.collectAsStateWithLifecycle()

    when (val step = restore) {
        is RestoreStep.Choose -> AlertDialog(
            onDismissRequest = { actions.restore.value = null },
            title = { Text("Choose a backup") },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    step.backups.forEach { b ->
                        TextButton({ actions.download(b) }, Modifier.fillMaxWidth()) {
                            Text("${DateFormat.getDateTimeInstance().format(Date(b.modified))}\nKey ${b.keyId.take(6)}, version ${b.generation}")
                        }
                    }
                }
            },
            confirmButton = {},
            dismissButton = { TextButton({ actions.restore.value = null }) { Text("Cancel") } },
        )
        is RestoreStep.Unlock -> {
            var pass by remember(step) { mutableStateOf("") }
            AlertDialog(
                onDismissRequest = { actions.restore.value = null },
                title = { Text("Recovery passphrase") },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text("The backup is intact. Enter the passphrase you set when the key was generated.")
                        PassphraseField(pass, "Passphrase") { pass = it }
                        step.error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                    }
                },
                confirmButton = {
                    TextButton({ actions.finishRestore(step, pass) }, enabled = pass.isNotEmpty()) {
                        Text(if (key == KeyState.None) "Restore" else "Replace current key")
                    }
                },
                dismissButton = { TextButton({ actions.restore.value = null }) { Text("Cancel") } },
            )
        }
        null -> {}
    }
    busy?.let {
        AlertDialog(
            onDismissRequest = {},
            text = {
                Row(verticalAlignment = Alignment.CenterVertically) { CircularProgressIndicator(); Spacer(Modifier.width(16.dp)); Text(it) }
            },
            confirmButton = {},
            dismissButton = { if (it.contains("OneDrive")) TextButton({ actions.cancelBusy() }) { Text("Cancel sign-in") } },
        )
    }
    message?.let {
        AlertDialog(
            onDismissRequest = { actions.message.value = null },
            text = { Text(it) },
            confirmButton = { TextButton({ actions.message.value = null }) { Text("OK") } },
        )
    }
    pending?.let { RequestDialog(it, actions) }
}

@Composable
private fun RequestDialog(p: PendingRequest, actions: MainActivity) {
    var asked by remember(p) { mutableStateOf(false) }
    if (asked) return // Android's own prompt is on screen now
    AlertDialog(
        onDismissRequest = {},
        title = { Text(actions.title(p.request)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                p.request.rpId?.let { Text(it, style = MaterialTheme.typography.headlineSmall) }
                p.request.userName?.let { Text("Account: $it") }
                Text("Approve only if you just started this on your computer.")
            }
        },
        confirmButton = { Button({ asked = true; actions.approve(p) }) { Text("Approve") } },
        dismissButton = { TextButton({ p.deny() }) { Text("Deny") } },
    )
}

@Composable
private fun KeepScreenOn() {
    val window = LocalActivity.current?.window ?: return
    DisposableEffect(Unit) {
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        onDispose { window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON) }
    }
}
