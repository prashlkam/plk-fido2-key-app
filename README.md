# FIDO2 Key

An Android 12+ app that makes a phone act as a FIDO2 security key over Bluetooth or NFC, or by scanning the QR code a
browser shows for signing in with a phone. The key is a checksum-verified, encrypted `fido2key.img` file that can be
backed up to Google Drive or OneDrive.

**Status:** version 1.1 is built and passes its automated tests, but it hasn't been tested on a phone yet.

- [Setup: phone, Google Drive, OneDrive](docs/SETUP.md)
- [Phone test checklist](docs/PHONE-TEST.md)
- [Build plan](PLAN.md)

## Ways to sign in

Generate a key in Settings first. Every sign-in needs a fingerprint, face or PIN check on the phone.

| Method | Needs | Steps |
|---|---|---|
| Bluetooth | A phone that allows the Bluetooth HID device role | Connect > Use Bluetooth, pair the computer, then approve requests as they appear |
| NFC | An NFC reader on the computer | Authenticate > Authenticate, then hold the phone to the reader within 60 seconds |
| QR code | Internet and Bluetooth on both devices, Google Play services on the phone | Choose a phone or another device in the browser, then Authenticate > Scan QR code |

## Build and test

```bash
export JAVA_HOME=~/Android/jdk-21
```

```bash
./gradlew :core:test :app:testDebugUnitTest :app:lintRelease :app:assembleRelease
```

```bash
interop/run.sh
```

This drives the CTAP2 engine with python-fido2 over simulated Bluetooth and NFC links.

```bash
interop/hybrid.sh
```

This one tests QR sign-in with webauthn-rs acting as the computer. It needs git, Rust and the
internet: it downloads and builds webauthn-rs, and goes through the real public tunnel server.

`release.keystore` and `keystore.properties` sign the app and are not in version control. **Back them up
somewhere safe**: without them you can't publish an update that installs over the existing app.

## Layout

| Path | Contents |
|---|---|
| `core/` | Everything that doesn't need Android: key file, CTAP2 engine, Bluetooth, NFC and QR (hybrid) transports, cloud clients |
| `app/` | Keystore lock, fingerprint/PIN prompt, Bluetooth HID, NFC card service, QR scanning, screens |
| `interop/` | python-fido2 and webauthn-rs tests |

## Design notes

- **Key file.** A random data key encrypts the contents with AES-256-GCM. That data key is stored twice: wrapped by
  an Android Keystore key that needs a fingerprint, strong face or PIN check for every use, and wrapped by the
  recovery passphrase (Argon2id, 64 MiB).
- **Readable without unlocking:** the number of passkeys, and salted hashes of their IDs. The hashes let the app
  answer a computer's silent "do you have this passkey?" check, which browsers send before asking the user. That
  answer carries a placeholder signature that never verifies. Site names and accounts are always encrypted.
- **Signature counter is always 0**, meaning "not supported". A counter would go backwards after a restore and make
  sites think the key was cloned.
- **QR sign-in** is the CTAP 2.2 hybrid transport. The computer and phone talk through Google's public tunnel server
  (`cable.ua5v.com`), which every browser knows and which sees only encrypted data. The phone also broadcasts a short
  encrypted Bluetooth signal, and a computer that didn't receive it can't connect. That stops a distant attacker from
  tricking someone into scanning their code. Computers are never remembered, so every sign-in needs a new code.
- **The QR scanner** belongs to Google Play services, so the app has no camera permission, and a phone without Play
  services can't use it.
- **Backups** are new files each time, named by key, version and hash. The latest three per key are kept, and a failed
  upload can't damage an earlier backup.
- **Cloud access** is requested each time. The app stores no cloud tokens.
- **No CTAP PIN.** The phone verifies the user itself, so software that insists on a CTAP PIN won't work with it.
  python-fido2's high-level client has a bug with such keys; the tests work around it.
