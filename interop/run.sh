#!/usr/bin/env bash
# Tests the CTAP2 engine with python-fido2, an independent FIDO2 implementation. Needs Java 21 and uv.
set -euo pipefail
cd "$(dirname "$0")/.."
export JAVA_HOME="${JAVA_HOME:-$HOME/Android/jdk-21}"
CLASSPATH_FOR_TEST="$(./gradlew -q :core:printTestClasspath | tail -1)"
export CLASSPATH_FOR_TEST
exec uv run --no-project --with 'fido2==2.*' python interop/test_interop.py
