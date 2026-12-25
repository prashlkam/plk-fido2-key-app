# Phone test checklist

None of this can be tested without a phone. Do step 1 first: if it fails, Bluetooth can't work on that phone.

## 1. Bluetooth HID check

Open the app > Connect > Use Bluetooth.

- **"Ready to connect"**: the phone allows the HID role. Continue.
- **"Bluetooth key unavailable"**: turn Bluetooth on and try again. If it stays, the phone maker blocks the role; use NFC.

## 2. Generate and back up

- [ ] Settings > Generate key asks for a passphrase, then a fingerprint or PIN.
- [ ] Generate key is now greyed out.
- [ ] Cancelling the fingerprint prompt during generation leaves no key.

## 3. Bluetooth

1. Connect > Pair a new computer, then pair from the computer's Bluetooth settings.
2. On Linux, check that the computer sees a security key:

```bash
fido2-token -L
```

- [ ] Register and sign in at <https://webauthn.io>. The app shows the site name first.
- [ ] Cancel the fingerprint prompt: the site must report a failure.
- [ ] Cancel in the browser: the prompt on the phone closes.

If `fido2-token -L` lists nothing on Linux although the phone is connected, your user may lack access to the
`/dev/hidraw*` device. Compare with `sudo fido2-token -L`.

## 4. NFC (needs a reader)

- [ ] Authenticate > Authenticate, confirm, then hold the phone to the reader: register and sign in.
- [ ] A second request without a new approval is refused.

## 5. QR code

The computer needs Bluetooth on and an internet connection. No pairing. Use Chrome or Edge.

1. At <https://webauthn.io>, register and choose to use a phone or another device, so the browser shows a QR code.
2. In the app: Authenticate > Scan QR code. The first scan may have to wait for Google Play services to download the scanner.

- [ ] The browser notices the phone within a few seconds, the app shows the site name, and approving registers.
- [ ] Signing in the same way works.
- [ ] Deny in the app: the site must report a failure.
- [ ] Cancel in the browser: the prompt on the phone closes.
- [ ] With the computer's Bluetooth off, nothing can be approved, and the app says the computer didn't answer.
- [ ] Repeat on each system you use. Windows and macOS have their own QR dialogs, which weren't tested here.

## 6. Backup and restore, for each cloud

- [ ] Back up reports that the uploaded copy matches.
- [ ] Create another passkey: the app warns that it isn't backed up.
- [ ] Uninstall, reinstall, restore: an existing login still works.
- [ ] A wrong passphrase leaves the current key working.

## 7. Damaged key (debug build only)

Use a spare key. This changes one byte, after which authentication must be blocked:

```bash
~/Android/Sdk/platform-tools/adb shell "run-as dev.plk.fido2key sh -c 'printf X | dd of=files/key/fido2key.img bs=1 seek=200 conv=notrunc'"
```
