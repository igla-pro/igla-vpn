#!/usr/bin/env bash
# Rebuild only ByeDPI from its pinned source. Carry forward signed APK AWG bytes.
set -euo pipefail
here="$(cd -- "$(dirname -- "$0")" && pwd)"
source "$here/sources.lock"

if [[ $# != 2 ]]; then
  echo "Usage: $0 /absolute/path/to/previous-signed.apk /absolute/path/to/native-extras.aar" >&2
  exit 2
fi
base="$1"
out="$2"
[[ "$base" = /* && -f "$base" && "$out" = /* && "$out" = *.aar && ! -e "$out" ]] ||
  { echo "Expected existing absolute signed APK and a new absolute output AAR" >&2; exit 2; }
repo="$(cd "$here/.." && pwd)"
base="$(realpath "$base")"
out="$(realpath -m "$out")"
[[ "$base" != "$repo/"* && "$out" != "$repo/"* ]] ||
  { echo "Native artifacts must remain outside the repository" >&2; exit 2; }
[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] ||
  { echo "This builder requires Linux x86_64" >&2; exit 2; }
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
[[ -n "$sdk" ]] || { echo "Set ANDROID_HOME or ANDROID_SDK_ROOT" >&2; exit 2; }
export ANDROID_HOME="$sdk"
export ANDROID_SDK_ROOT="$sdk"
toolchain="$sdk/ndk/$NDK_VERSION/toolchains/llvm/prebuilt/linux-x86_64/bin"
[[ -x "$toolchain/llvm-strip" && -d "$sdk/platforms/android-36" && -d "$sdk/build-tools/36.0.0" ]] ||
  { echo "Install Android SDK 36, build-tools 36.0.0 and NDK $NDK_VERSION" >&2; exit 2; }
for program in git python3 make cc; do command -v "$program" >/dev/null; done

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
# Derive supported ABI set from the previous signed APK.
python3 - "$base" > "$work/abis" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    abis = sorted({n.split('/')[1] for n in z.namelist()
                  if n.startswith('lib/') and n.endswith('/libwg-go.so')})
    bye = {n.split('/')[1] for n in z.namelist()
           if n.startswith('lib/') and n.endswith('/libigla_byedpi.so')}
    assert set(abis) == bye and set(abis) <= {'arm64-v8a','armeabi-v7a','x86','x86_64'} and abis
print('\n'.join(abis))
PY
mapfile -t abis < "$work/abis"
# Fetch the exact main commit, not a moving branch or release tag.
git init -q "$work/bye"
git -C "$work/bye" remote add origin "$BYEDPI_URL"
git -C "$work/bye" fetch --depth 1 origin "$BYEDPI_COMMIT"
git -C "$work/bye" checkout -q --detach FETCH_HEAD
test "$(git -C "$work/bye" rev-parse HEAD)" = "$BYEDPI_COMMIT"
# Test the very same source locally before cross-compilation.
make -C "$work/bye" -j2 CC=cc
python3 "$here/qa-byedpi.py" "$work/bye/ciadpi" "$repo/app/src/main/java/pro/igla/vpn/ByeDpiPresets.java"

# Build the original MIT C project as a PIE Android executable. The lib*.so
# filename is the Android native packaging convention, not a JNI API.
mkdir -p "$work/byedpi-bin"
for abi in "${abis[@]}"; do
  case "$abi" in
    arm64-v8a) target=aarch64-linux-android ;;
    armeabi-v7a) target=armv7a-linux-androideabi ;;
    x86) target=i686-linux-android ;;
    x86_64) target=x86_64-linux-android ;;
    *) exit 1 ;;
  esac
  cc="$toolchain/$target$ANDROID_API-clang"
  [[ -x "$cc" ]]
  make -C "$work/bye" clean
  make -C "$work/bye" -j2 CC="$cc" \
    CFLAGS="-I. -std=c99 -O2 -fPIE -Wall -Wextra -Wno-unused-parameter" \
    LDFLAGS="-pie -Wl,-z,max-page-size=16384"
  "$toolchain/llvm-strip" --strip-unneeded "$work/bye/ciadpi" \
    -o "$work/byedpi-bin/$abi"
done

# Build a minimal local AAR, with no additional Android service declarations.
# Validate the ELF architecture and load segment alignment before packaging.
python3 - "$work" "$base" "$here/sources.lock" <<'PY'
import io, pathlib, struct, sys, zipfile

root, previous_path, lock = map(pathlib.Path, sys.argv[1:])
abis = (root / 'abis').read_text().splitlines()
machines = {'arm64-v8a': (2, 183), 'armeabi-v7a': (1, 40), 'x86': (1, 3), 'x86_64': (2, 62)}
def check_elf(data, abi, executable):
    cls, machine = machines[abi]
    if data[:6] != b'\x7fELF' + bytes([cls, 1]):
        raise ValueError(f'{abi}: invalid ELF class or byte order')
    hdr = struct.unpack_from('<HHIQQQIHHHHHH' if cls == 2 else '<HHIIIIIHHHHHH', data, 16)
    typ, actual, _, _, phoff, _, _, _, entsize, num, *_ = hdr
    if typ != 3 or actual != machine:
        raise ValueError(f'{abi}: invalid ELF type or machine')
    loads = 0
    interp = False
    for i in range(num):
        p = struct.unpack_from('<IIQQQQQQ' if cls == 2 else '<IIIIIIII', data, phoff + i * entsize)
        if p[0] == 3:
            interp = True
        if p[0] == 1:
            loads += 1
            offset, addr = (p[2], p[3]) if cls == 2 else (p[1], p[2])
            if p[-1] < 16384 or (offset - addr) % 16384:
                raise ValueError(f'{abi}: ELF PT_LOAD not 16 KiB aligned')
    if not loads or interp != executable:
        raise ValueError(f'{abi}: unexpected native binary kind')

with zipfile.ZipFile(previous_path) as previous, zipfile.ZipFile(root / 'extras.aar', 'w', zipfile.ZIP_DEFLATED) as result:
    result.writestr('AndroidManifest.xml',
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="pro.igla.vpn.nativeextras"/>')
    empty = io.BytesIO()
    with zipfile.ZipFile(empty, 'w'):
        pass
    result.writestr('classes.jar', empty.getvalue())
    for abi in abis:
        name = f'jni/{abi}/libwg-go.so'
        go = previous.read('lib/' + name[4:])
        bye = (root / 'byedpi-bin' / abi).read_bytes()
        check_elf(go, abi, False)
        check_elf(bye, abi, True)
        assert bye != previous.read(f'lib/{abi}/libigla_byedpi.so'), 'ByeDPI unchanged: ' + abi
        result.writestr(name, go)
        result.writestr(f'jni/{abi}/libigla_byedpi.so', bye)
    for name in previous.namelist():
        if name.startswith('assets/native-extras/') and name not in (
                'assets/native-extras/sources.lock', 'assets/native-extras/byedpi-LICENSE.txt'):
            result.writestr(name, previous.read(name))
    result.write(lock, 'assets/native-extras/sources.lock')
    result.write(root / 'bye/LICENSE', 'assets/native-extras/byedpi-LICENSE.txt')

PY
mkdir -p "$(dirname "$out")"
# Never overwrite an existing published artifact.
( set -o noclobber; cat "$work/extras.aar" > "$out" )
sha256sum "$out"
