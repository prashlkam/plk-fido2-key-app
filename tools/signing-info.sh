#!/usr/bin/env bash
# Prints the public values that the Google and Microsoft registrations ask for.
set -euo pipefail
cd "$(dirname "$0")/.."
JAVA_HOME="${JAVA_HOME:-$HOME/Android/jdk-21}"
get() { sed -n "s/^$1=//p" keystore.properties; }
PW="$(get storePassword)"; export PW
cert() { "$JAVA_HOME/bin/keytool" -exportcert -keystore "$(get storeFile)" -storepass:env PW -alias "$(get keyAlias)" 2>/dev/null; }
echo "Package name:             dev.plk.fido2key"
echo "SHA-1 (Google):           $(cert | sha1sum | cut -c1-40 | sed 's/../&:/g; s/:$//' | tr a-f A-F)"
echo "Signature hash (Microsoft): $(cert | openssl dgst -sha1 -binary | base64)"
