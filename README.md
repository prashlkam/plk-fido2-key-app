# FIDO2 Key

An Android 12+ app that makes a phone act as a FIDO2 security key over Bluetooth or NFC. The key is a
checksum-verified, encrypted `fido2key.img` file that can be backed up to Google Drive or OneDrive.

- [Setup: phone, Google Drive, OneDrive](docs/SETUP.md)
- [Phone test checklist](docs/PHONE-TEST.md)
- [Original plan](PLAN.md)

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

The last one drives the CTAP2 engine with python-fido2 over simulated Bluetooth and NFC links.

`release.keystore` and `keystore.properties` sign the app and are not in version control. **Back them up
somewhere safe**: without them you can't publish an update that installs over the existing app.

## Layout

| Path | Contents |
|---|---|
| `core/` | Everything that doesn't need Android: key file, CTAP2 engine, Bluetooth and NFC framing, cloud clients |
| `app/` | Keystore lock, fingerprint/PIN prompt, Bluetooth HID, NFC card service, screens |
| `interop/` | python-fido2 tests |

## Design notes

- **Key file.** A random data key encrypts the contents with AES-256-GCM. That data key is stored twice: wrapped by
  an Android Keystore key that needs a fingerprint, strong face or PIN check for every use, and wrapped by the
  recovery passphrase (Argon2id, 64 MiB).
- **Readable without unlocking:** the number of passkeys, and salted hashes of their IDs. The hashes let the app
  answer a computer's silent "do you have this passkey?" check, which browsers send before asking the user. That
  answer carries a placeholder signature that never verifies. Site names and accounts are always encrypted.
- **Signature counter is always 0**, meaning "not supported". A counter would go backwards after a restore and make
  sites think the key was cloned.
- **Backups** are new files each time, named by key, version and hash. The latest three per key are kept, and a failed
  upload can't damage an earlier backup.
- **Cloud access** is requested each time. The app stores no cloud tokens.
- **No CTAP PIN.** The phone verifies the user itself, so software that insists on a CTAP PIN won't work with it.
  python-fido2's high-level client has a bug with such keys; the tests work around it.
