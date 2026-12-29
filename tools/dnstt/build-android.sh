#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
out="$(realpath -m "${1:-$root/app/build/dnstt-jni}")"
sdk="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
ndk="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [[ -z "$ndk" && -n "$sdk" ]]; then
  ndk="$(find "$sdk/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -1)"
fi
test -d "$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export GOSUMDB=sum.golang.org
for abi in arm64-v8a x86_64; do
  case "$abi" in
    arm64-v8a) arch=arm64; triple=aarch64-linux-android;;
    x86_64) arch=amd64; triple=x86_64-linux-android;;
  esac
  mkdir -p "$out/$abi" "$tmp/$abi"
  export GOOS=android GOARCH="$arch" CGO_ENABLED=1 CC="$bin/${triple}29-clang"
  (cd "$tmp/$abi"; go mod init igla-dnstt-client; go get www.bamsoftware.com/git/dnstt.git/dnstt-client@v1.20260501.0; go build -trimpath -buildmode=pie -o "$out/$abi/libigla_dnstt.so" www.bamsoftware.com/git/dnstt.git/dnstt-client)
  (cd "$root/tools/dnstt"; go build -mod=mod -trimpath -buildmode=pie -o "$out/$abi/libigla_dnstt_ssh.so" .)
done
