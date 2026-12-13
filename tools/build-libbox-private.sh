#!/usr/bin/env bash
# Private development only. Do not upload AAR/APK or add to public CI until B04 is resolved.
set -euo pipefail
umask 077
readonly TAG=v1.14.9
readonly SOURCE_SHA=45705f2fd5aaece9b64ee55802b5ec04e658c6a0
readonly MOBILE_VERSION=v0.1.12
readonly NDK_VERSION=28.0.13004108
readonly GO_VERSION=go1.26.0
[[ $# == 1 ]] || { echo "Usage: bash tools/build-libbox-private.sh /absolute/private/output-parent" >&2; exit 2; }
[[ "$1" = /* && -d "$1" ]] || { echo "An existing absolute private output directory is required" >&2; exit 2; }
: "${ANDROID_HOME:?Set ANDROID_HOME to the Android SDK}"
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/$NDK_VERSION"
[[ -f "$ANDROID_HOME/licenses/android-sdk-license" && -f "$ANDROID_NDK_HOME/source.properties" ]] || { echo "Install SDK and pinned NDK $NDK_VERSION and accept SDK licenses" >&2; exit 2; }
export GOTOOLCHAIN=local
[[ "$(go env GOVERSION)" == "$GO_VERSION" ]] || { echo "Expected $GO_VERSION" >&2; exit 2; }
JAVA_BIN="${JAVA_HOME:+$JAVA_HOME/bin/}java"
JAVAP_BIN="${JAVA_HOME:+$JAVA_HOME/bin/}javap"
"$JAVA_BIN" --version | grep -q 'openjdk 17' || { echo "Expected OpenJDK 17" >&2; exit 2; }
out="$(mktemp -d "$1/libbox-$TAG.XXXXXXXX")"
work="$(mktemp -d)"
# Go's module cache contains read-only directories. Restore owner write
# permission before deleting this script-owned temporary tree.
cleanup() {
  local status=$?
  trap - EXIT
  if ! chmod -R u+w "$work" || ! rm -rf "$work"; then
    echo "Temporary build directory cleanup failed" >&2
    if [[ "$status" == 0 ]]; then status=1; fi
  fi
  exit "$status"
}
trap cleanup EXIT
export GOPATH="$work/gopath"
export GOBIN="$GOPATH/bin"
export PATH="$GOBIN:$PATH"
git clone --depth 1 --branch "$TAG" https://github.com/SagerNet/sing-box.git "$work/sing-box"
cd "$work/sing-box"
[[ "$(git rev-parse HEAD)" == "$SOURCE_SHA" ]] || { echo "Upstream commit mismatch" >&2; exit 1; }
[[ "$(git describe --tags --exact-match)" == "$TAG" ]]
go mod download
go mod verify
go install "github.com/sagernet/gomobile/cmd/gomobile@$MOBILE_VERSION"
go install "github.com/sagernet/gomobile/cmd/gobind@$MOBILE_VERSION"
gomobile init
# Official build entry point, default Android target (all supported ABIs).
go run ./cmd/internal/build_libbox -target android
test -s libbox.aar
cp libbox.aar "$out/"
cp LICENSE go.mod go.sum "$out/"
go list -m -json all > "$out/go-modules.json"
{
  printf 'upstream=%s\ntag=%s\ncommit=%s\ngomobile=%s\nndk=%s\n' 'https://github.com/SagerNet/sing-box' "$TAG" "$SOURCE_SHA" "$MOBILE_VERSION" "$NDK_VERSION"
  go version
  "$JAVA_BIN" --version
  cat "$ANDROID_NDK_HOME/source.properties"
  go version -m "$GOBIN/gomobile" "$GOBIN/gobind"
} > "$out/provenance.txt"
unzip -p "$out/libbox.aar" classes.jar > "$out/classes.jar"
unzip -Z1 "$out/libbox.aar" > "$out/aar-entries.txt"
jar tf "$out/classes.jar" > "$out/java-classes.txt"
for cls in Libbox SetupOptions OverrideOptions CommandServer CommandServerHandler PlatformInterface TunOptions LocalDNSTransport RoutePrefix RoutePrefixIterator StringIterator NetworkInterface NetworkInterfaceIterator InterfaceUpdateListener; do
  "$JAVAP_BIN" -classpath "$out/classes.jar" -public -s "io.nekohasekai.libbox.$cls"
done > "$out/java-api.txt"
grep -q '^jni/arm64-v8a/.*\.so$' "$out/aar-entries.txt"
(cd "$out" && sha256sum libbox.aar classes.jar LICENSE go.mod go.sum go-modules.json provenance.txt aar-entries.txt java-classes.txt java-api.txt > SHA256SUMS)
printf 'Private development output: %s\n' "$out"
printf 'B03/B05 and Java API review remain required; do not distribute.\n'
