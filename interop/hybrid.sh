#!/usr/bin/env bash
# Tests QR sign-in with webauthn-rs, an independent implementation of the computer's side: one registration and one
# sign-in, each through its own QR code and the real public tunnel server. Only the Bluetooth radio is replaced, by a
# local socket. Needs Java 21, git, Rust and the internet.
set -euo pipefail
cd "$(dirname "$0")/.."
export JAVA_HOME="${JAVA_HOME:-$HOME/Android/jdk-21}"
export ADVERT_PORT="${ADVERT_PORT:-47613}"
SOURCE="${WEBAUTHN_RS:-build/webauthn-rs}"
COMMIT=cbceffac3226bef1099fb9b1b0862677c99c30b2

if [ ! -d "$SOURCE" ]; then
    git init -q "$SOURCE"
    git -C "$SOURCE" fetch -q --depth 1 https://github.com/kanidm/webauthn-rs.git "$COMMIT"
    git -C "$SOURCE" checkout -q FETCH_HEAD
    git -C "$SOURCE" apply "$PWD/interop/hybrid/local-broadcast.patch"
fi
cargo build -q --manifest-path "$SOURCE/Cargo.toml" -p webauthn-authenticator-rs --example authenticate --features cable,ui-cli
CLASSPATH_FOR_TEST="$(./gradlew -q :core:printTestClasspath | tail -1)"

exec "$JAVA_HOME/bin/java" -cp "$CLASSPATH_FOR_TEST" dev.plk.fido2key.core.HybridInteropKt "$SOURCE/target/debug/examples/authenticate"
