# FIDO2 key app for Android 12: single-stage build plan

**Goal:** one Android app that makes the phone act as a FIDO2 security key over Bluetooth or NFC. The key lives in a checksum-verified `.img` file that can be backed up to Google Drive or OneDrive.

## Assumptions to confirm

1. **External device:** a computer whose browser asks for a security key. A door lock or custom hardware would need its own FIDO2 support.
2. **`.img` file:** the app creates it in its own format. An existing `.img` would need its format documented, as import isn't covered here.
3. **Phone:** it allows the Bluetooth HID device role. [WioKey](https://github.com/WIOsense/wiokey-android), a similar app, reports that some makers, such as OnePlus and Nokia, don't.

## Main decisions

| Area | Choice |
|---|---|
| App | Kotlin and Jetpack Compose, minimum Android 12 (API 31) |
| Bluetooth | Phone appears as a **Bluetooth HID security key**. WioKey reports this working with Windows 10, and with Chrome on macOS and Linux. |
| Why not FIDO's BLE transport | [Windows 11 support is in doubt](https://groups.google.com/a/fidoalliance.org/g/fido-dev/c/518yeFswLt0) |
| NFC | Phone emulates a FIDO2 card, so the computer needs an NFC reader |
| Protocol | CTAP2: register, sign in, get info, cancel |
| Google Drive | [Hidden app folder](https://developers.google.com/workspace/drive/api/guides/appdata), with no access to the user's other files |
| OneDrive | [App folder](https://learn.microsoft.com/en-us/graph/onedrive-sharepoint-appfolder), personal accounts only with this permission |

## Key file

- **Files:** `fido2key.img` and `fido2key.img.sha256`, in the app's private storage.
- **Contents:** a master secret plus the passkeys for each site, encrypted with AES-256-GCM.
- **Two ways to unlock:**
  - on this phone, a hardware-backed Android key released by fingerprint, face or PIN
  - on a new phone, a recovery passphrase set when the key is generated
- **Tampering:** SHA-256 catches corruption, but an attacker could replace both files. AES-GCM also detects changes made without the key.
- **Updates:** each new passkey rewrites the image and checksum together, and an interrupted write must be recoverable.

## Screens and behaviour

### Connect

- Choose Bluetooth (pair or reconnect) or NFC (hold to reader).
- Show the connection status, and keep the app open during use.

### Authenticate

1. Verify the user by fingerprint, face or PIN.
2. Check the `.img` against its SHA-256. On a mismatch, stop and offer Restore.
3. Decrypt the key, sign the request, send it, then clear the key from memory.

- **Bluetooth:** the request arrives first, and the app shows the site name before the user approves.
- **NFC:** tap Authenticate first, then hold the phone to the reader. This approves one request within 60 seconds.

### Settings

- **Generate key:** enabled only when no key exists.
- **Back up key:** upload both files, download them again and compare hashes before reporting success. Warn when new passkeys aren't backed up.
- **Restore key:** download, check the hash, ask for the passphrase, then lock the key to this phone. Confirm before replacing an existing key.

## Build order (one release)

1. Set up the project, Android SDK, permissions and three-button UI.
2. Build the key file: format, encryption, checksum and safe writes.
3. Add user verification and the Authenticate sequence.
4. Build the CTAP2 engine and test it against `python-fido2`.
5. Add Bluetooth HID, then NFC.
6. Add Google Drive and OneDrive backup and restore.
7. Test on the phone and produce a signed APK.

Before step 5, run a quick Bluetooth HID check on the phone, because failure there changes the design.

## Done when

- [ ] You can register and sign in at a WebAuthn test site over Bluetooth.
- [ ] The same works over NFC with a reader.
- [ ] A failed or cancelled fingerprint/PIN check never produces a signature.
- [ ] Changing one byte of the `.img` blocks authentication.
- [ ] Generate is unavailable when a key exists.
- [ ] A backup from each cloud restores after a reinstall, and an existing login still works.
- [ ] A wrong passphrase or damaged backup leaves the current key untouched.

## Limits

- **Security:** a key that can be backed up is less secure than one locked in hardware. Anyone with the backup and passphrase can use it, so the passphrase must be strong.
- **Face unlock:** many Android phones' face unlock isn't rated strong enough to release encryption keys. Those phones will use fingerprint or PIN.
- **Certification:** the app won't be FIDO certified, so sites that require certified keys may reject it.
- **Screen lock:** removing it can make the key unusable on that phone, so a backup would need to be restored.

## Needed from the project owner

- The phone model, with USB debugging enabled. An emulator can't test the Bluetooth or NFC connection.
- A Google Cloud project and a Microsoft app registration for the backups.
- An NFC reader, if NFC is to be tested.

## Existing alternative

[fidont](https://github.com/Z1xus/fidont) already covers much of this on Android 12+, including NFC, Bluetooth and encrypted backup to a file.
