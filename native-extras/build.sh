#!/usr/bin/env bash
# Build only the new optional native components, never Xray or sing-box.
set -euo pipefail
here="$(cd -- "$(dirname -- "$0")" && pwd)"
source "$here/sources.lock"

if [[ $# != 2 ]]; then
  echo "Usage: $0 /absolute/path/to/existing-dual.aar /absolute/path/to/native-extras.aar" >&2
  exit 2
fi
base="$1"
out="$2"
[[ "$base" = /* && -f "$base" && "$out" = /* && "$out" = *.aar && ! -e "$out" ]] ||
  { echo "Expected existing absolute base AAR and a new absolute output AAR" >&2; exit 2; }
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
for program in git python3 make java; do command -v "$program" >/dev/null; done

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
# Derive the ABI set from the existing protected AAR. Do not introduce an ABI
# for which one of the existing cores might be absent.
python3 - "$base" > "$work/abis" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    abis = sorted({n.split('/')[1] for n in z.namelist()
                  if n.startswith('jni/') and n.endswith('.so') and len(n.split('/')) == 3})
supported = {'arm64-v8a', 'armeabi-v7a', 'x86', 'x86_64'}
if not abis or not set(abis) <= supported:
    raise SystemExit('Unsupported or empty existing native ABI set: ' + str(abis))
print('\n'.join(abis))
PY
mapfile -t abis < "$work/abis"

checkout() {
  local url="$1" tag="$2" commit="$3" dir="$4"
  git init -q "$dir"
  git -C "$dir" remote add origin "$url"
  git -C "$dir" fetch --depth 1 origin "refs/tags/$tag"
  git -C "$dir" checkout -q --detach FETCH_HEAD
  [[ "$(git -C "$dir" rev-parse HEAD)" == "$commit" ]] ||
    { echo "Upstream tag $tag does not resolve to locked commit" >&2; exit 1; }
}
checkout "$AWG_ANDROID_URL" "$AWG_ANDROID_TAG" "$AWG_ANDROID_COMMIT" "$work/awg"
checkout "$AWG_GO_URL" "$AWG_GO_TAG" "$AWG_GO_COMMIT" "$work/awg-go"
# Fetch the exact main commit, not a moving branch or release tag.
git init -q "$work/bye"
git -C "$work/bye" remote add origin "$BYEDPI_URL"
git -C "$work/bye" fetch --depth 1 origin "$BYEDPI_COMMIT"
git -C "$work/bye" checkout -q --detach FETCH_HEAD
test "$(git -C "$work/bye" rev-parse HEAD)" = "$BYEDPI_COMMIT"

# The official Android tunnel build supplies the JNI bridge. We do not merge
# its Java VpnService, UI or the wg / wg-quick executable tools into igLA.
git -C "$work/awg" submodule update --init --recursive
grep -F "github.com/amnezia-vpn/amneziawg-go/v3 $AWG_GO_TAG" \
  "$work/awg/tunnel/tools/libwg-go/go.mod" >/dev/null
(
  cd "$work/awg"
  ANDROID_PACKAGE_NAME=pro.igla.vpn bash ./gradlew --no-daemon :tunnel:assembleRelease
)
awg_aar="$work/awg/tunnel/build/outputs/aar/tunnel-release.aar"
[[ -f "$awg_aar" ]] || { echo "Upstream tunnel AAR missing" >&2; exit 1; }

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
python3 - "$work" "$awg_aar" "$here/sources.lock" <<'PY'
import io, pathlib, struct, sys, zipfile

root, awg_path, lock = map(pathlib.Path, sys.argv[1:])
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

with zipfile.ZipFile(awg_path) as awg, zipfile.ZipFile(root / 'extras.aar', 'w', zipfile.ZIP_DEFLATED) as result:
    result.writestr('AndroidManifest.xml',
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="pro.igla.vpn.nativeextras"/>')
    empty = io.BytesIO()
    with zipfile.ZipFile(empty, 'w'):
        pass
    result.writestr('classes.jar', empty.getvalue())
    for abi in abis:
        name = f'jni/{abi}/libwg-go.so'
        go = awg.read(name)
        bye = (root / 'byedpi-bin' / abi).read_bytes()
        check_elf(go, abi, False)
        check_elf(bye, abi, True)
        result.writestr(name, go)
        result.writestr(f'jni/{abi}/libigla_byedpi.so', bye)
    for name, path in (
        ('sources.lock', lock),
        ('amneziawg-android-LICENSE.txt', root / 'awg/COPYING'),
        ('amneziawg-go-LICENSE.txt', root / 'awg-go/LICENSE'),
        ('byedpi-LICENSE.txt', root / 'bye/LICENSE'),
        ('amneziawg-go.sum', root / 'awg/tunnel/tools/libwg-go/go.sum'),
    ):
        result.write(path, 'assets/native-extras/' + name)
PY
mkdir -p "$(dirname "$out")"
# Never overwrite an existing published artifact.
( set -o noclobber; cat "$work/extras.aar" > "$out" )
sha256sum "$out"
