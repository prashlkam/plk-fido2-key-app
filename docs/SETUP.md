# Setup

## Install on the phone

1. Set a screen lock on the phone, then turn on Developer options > USB debugging.
2. Connect it by USB and accept the prompt on the phone.
3. Install:

```bash
~/Android/Sdk/platform-tools/adb install -r dist/fido2-key-1.1.apk
```

## Values the cloud registrations need

```bash
tools/signing-info.sh
```

## Google Drive

1. In [Google Cloud Console](https://console.cloud.google.com/), create a project and enable the **Google Drive API**.
2. Set up the OAuth consent screen (Google Auth Platform) as **External**. Add the scope
   `https://www.googleapis.com/auth/drive.appdata`, and add your own Google account as a test user.
3. Under Clients, create an OAuth client of type **Android** with the package name and SHA-1 printed above.

Nothing goes into the app: Google recognises it by package name and signature.

## OneDrive (personal accounts)

1. In [Microsoft Entra](https://entra.microsoft.com/) > App registrations, register an app that supports
   **personal Microsoft accounts**.
2. Under Authentication, add the **Android** platform with the package name and signature hash printed above. The
   redirect address it shows should start with `msauth://dev.plk.fido2key/`.
3. Under API permissions, add the delegated Microsoft Graph permission **Files.ReadWrite.AppFolder**.
4. Copy the Application (client) ID into `local.properties`, then rebuild and reinstall:

```properties
onedrive.clientId=00000000-0000-0000-0000-000000000000
```

If sign-in reports that the app must be a confidential client, turn on **Allow public client flows** under Authentication.
