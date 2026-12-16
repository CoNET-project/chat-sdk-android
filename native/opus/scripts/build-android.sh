#!/bin/bash
# Rebuild libbeamio_opus.so and libbeamio_opus_jni.so for arm64-v8a, armeabi-v7a and x86_64 from in-repo sources.
# No network access: the opus-1.6.1 subset is native/opus/upstream/opus-1.6.1, checked against its manifest.
#
# Required environment:
#   ANDROID_SDK_ROOT or ANDROID_HOME  Android SDK root (contains cmake/3.22.1/bin/{cmake,ninja} and ndk/27.3.13750724)
# Optional environment:
#   OPUS_BUILD_DIR   build root outside the repository (default: ${TMPDIR:-/tmp}/beamio-opus-build). Use a new,
#                    empty directory for every clean build.
#   OPUS_OUT_DIR     output directory (default: <OPUS_BUILD_DIR>/out)
#   OPUS_TARBALL     path to opus-1.6.1.tar.gz. If set, the tarball sha256 is checked and every subset file is
#                    compared with a fresh extraction in a new temporary directory.
set -euo pipefail

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
OPUS_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
REPO_ROOT=$(CDPATH= cd -- "$OPUS_DIR/../.." && pwd)
OPUS_ROOT="$OPUS_DIR/upstream/opus-1.6.1"
MANIFEST="$OPUS_DIR/upstream/opus-1.6.1.SHA256SUMS"
PIN_FILE="$OPUS_DIR/expected-libbeamio-opus.sha256"
REQUIRED_NDK=27.3.13750724
REQUIRED_CMAKE=3.22.1
REQUIRED_NINJA=1.10.2
EXPECTED_TARBALL_SHA=6ffcb593207be92584df15b32466ed64bbec99109f007c82205f0194572411a1
LOCKED_SOURCE_DATE_EPOCH=1768348800
LOCKED_ANDROID_API=24

if [[ -n "${SOURCE_DATE_EPOCH:-}" && "$SOURCE_DATE_EPOCH" != "$LOCKED_SOURCE_DATE_EPOCH" ]]; then
  echo "BUILD_FAIL SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH want=$LOCKED_SOURCE_DATE_EPOCH" >&2
  exit 1
fi
SOURCE_DATE_EPOCH=$LOCKED_SOURCE_DATE_EPOCH
export SOURCE_DATE_EPOCH
ANDROID_API=$LOCKED_ANDROID_API

if [[ -z "${ANDROID_SDK_ROOT:-}" && -n "${ANDROID_HOME:-}" ]]; then
  ANDROID_SDK_ROOT=$ANDROID_HOME
fi
if [[ -z "${ANDROID_SDK_ROOT:-}" || ! -d "$ANDROID_SDK_ROOT" ]]; then
  echo "BUILD_FAIL ANDROID_SDK_ROOT or ANDROID_HOME must name the Android SDK directory" >&2
  exit 1
fi
ANDROID_NDK_ROOT="$ANDROID_SDK_ROOT/ndk/$REQUIRED_NDK"
NDK_VER=$(grep -E '^Pkg\.Revision[[:space:]]*=' "$ANDROID_NDK_ROOT/source.properties" 2>/dev/null | sed 's/^[^=]*=[[:space:]]*//' | tr -d '\r' || true)
if [[ "$NDK_VER" != "$REQUIRED_NDK" ]]; then
  echo "BUILD_FAIL NDK Pkg.Revision=$NDK_VER want=$REQUIRED_NDK at $ANDROID_NDK_ROOT" >&2
  exit 1
fi
echo "NDK_OK $NDK_VER"

CMAKE_BIN="$ANDROID_SDK_ROOT/cmake/$REQUIRED_CMAKE/bin/cmake"
NINJA_BIN="$ANDROID_SDK_ROOT/cmake/$REQUIRED_CMAKE/bin/ninja"
for tool in "$CMAKE_BIN" "$NINJA_BIN"; do
  if [[ ! -x "$tool" ]]; then
    echo "BUILD_FAIL missing $tool" >&2
    exit 1
  fi
done
CMAKE_VER_LINE=$("$CMAKE_BIN" --version | head -n1 | tr -d '\r')
case "$CMAKE_VER_LINE" in
  *" $REQUIRED_CMAKE"*|*"version $REQUIRED_CMAKE"*) ;;
  *) echo "BUILD_FAIL cmake version line='$CMAKE_VER_LINE' want=$REQUIRED_CMAKE" >&2; exit 1 ;;
esac
NINJA_VER=$("$NINJA_BIN" --version | head -n1 | tr -d '\r')
if [[ "$NINJA_VER" != "$REQUIRED_NINJA" ]]; then
  echo "BUILD_FAIL ninja version=$NINJA_VER want=$REQUIRED_NINJA" >&2
  exit 1
fi
echo "CMAKE_OK $CMAKE_VER_LINE"
echo "NINJA_OK $NINJA_VER"

sha256_of() { python3 -I -B -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"; }

# --- Subset manifest: every file of the in-repo opus-1.6.1 subset must match its recorded sha256 ---
python3 -I -B - "$MANIFEST" "$OPUS_ROOT" <<'PY'
import hashlib, os, sys
manifest, root = sys.argv[1], sys.argv[2]
bad = 0; n = 0
for line in open(manifest, encoding="utf-8"):
    line = line.rstrip("\n")
    if not line:
        continue
    digest, rel = line.split("  ", 1)
    n += 1
    path = os.path.join(root, rel)
    got = hashlib.sha256(open(path, "rb").read()).hexdigest() if os.path.isfile(path) else "MISSING"
    if got != digest:
        bad += 1
        print("MANIFEST_MISMATCH", rel, got, digest)
if bad:
    print("MANIFEST_FAIL", bad, "of", n)
    sys.exit(1)
print("MANIFEST_OK", n, "files")
PY

# --- Optional: verify the upstream tarball and the subset against a fresh extraction ---
if [[ -n "${OPUS_TARBALL:-}" ]]; then
  got_tar=$(sha256_of "$OPUS_TARBALL")
  if [[ "$got_tar" != "$EXPECTED_TARBALL_SHA" ]]; then
    echo "BUILD_FAIL tarball sha256=$got_tar want=$EXPECTED_TARBALL_SHA" >&2
    exit 1
  fi
  EXTRACT_DIR=$(mktemp -d "${TMPDIR:-/tmp}/beamio-opus-extract.XXXXXX")
  tar -xzf "$OPUS_TARBALL" -C "$EXTRACT_DIR"
  python3 -I -B - "$MANIFEST" "$OPUS_ROOT" "$EXTRACT_DIR/opus-1.6.1" <<'PY'
import hashlib, os, sys
manifest, subset, full = sys.argv[1:4]
bad = 0
for line in open(manifest, encoding="utf-8"):
    line = line.rstrip("\n")
    if not line:
        continue
    _, rel = line.split("  ", 1)
    a = hashlib.sha256(open(os.path.join(subset, rel), "rb").read()).hexdigest()
    b = hashlib.sha256(open(os.path.join(full, rel), "rb").read()).hexdigest()
    if a != b:
        bad += 1
        print("UPSTREAM_MISMATCH", rel)
if bad:
    sys.exit(1)
print("UPSTREAM_OK subset identical to tarball extraction")
PY
  rm -rf "$EXTRACT_DIR"
fi

BUILD_ROOT=${OPUS_BUILD_DIR:-"${TMPDIR:-/tmp}/beamio-opus-build"}
OUT_DIR=${OPUS_OUT_DIR:-"$BUILD_ROOT/out"}
mkdir -p "$BUILD_ROOT" "$OUT_DIR"

HOST_TAG=darwin-x86_64
if [[ "$(uname -s)" == "Linux" ]]; then
  HOST_TAG=linux-x86_64
fi
TOOLCHAIN="$ANDROID_NDK_ROOT/build/cmake/android.toolchain.cmake"
HOST_PREBUILT="$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt/$HOST_TAG"
STRIP_BIN="$HOST_PREBUILT/bin/llvm-strip"
OBJCOPY_BIN="$HOST_PREBUILT/bin/llvm-objcopy"
for tool in "$TOOLCHAIN" "$STRIP_BIN" "$OBJCOPY_BIN"; do
  if [[ ! -e "$tool" ]]; then
    echo "BUILD_FAIL missing $tool" >&2
    exit 1
  fi
done

align_check() {
  python3 -I -B - "$1" <<'PY'
import struct, sys
path = sys.argv[1]
data = open(path, "rb").read()
if data[:4] != b"\x7fELF":
    print("ALIGN_FAIL not ELF", path); sys.exit(5)
if data[4] == 2:
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize = struct.unpack_from("<H", data, 54)[0]
    e_phnum = struct.unpack_from("<H", data, 56)[0]
    align_at, align_fmt = 48, "<Q"
elif data[4] == 1:
    e_phoff = struct.unpack_from("<I", data, 28)[0]
    e_phentsize = struct.unpack_from("<H", data, 42)[0]
    e_phnum = struct.unpack_from("<H", data, 44)[0]
    align_at, align_fmt = 28, "<I"
else:
    print("ALIGN_FAIL unknown ELF class", path); sys.exit(5)
min_align = None
for i in range(e_phnum):
    off = e_phoff + i * e_phentsize
    if struct.unpack_from("<I", data, off)[0] != 1:
        continue
    align = struct.unpack_from(align_fmt, data, off + align_at)[0]
    if min_align is None or align < min_align:
        min_align = align
if min_align is None or min_align < 0x4000:
    print("ALIGN_FAIL min_PT_LOAD_p_align=%s %s" % (min_align, path)); sys.exit(6)
print("ALIGN_OK min_PT_LOAD_p_align=0x%x %s" % (min_align, path))
PY
}

build_abi() {
  local abi=$1
  local build_dir="$BUILD_ROOT/$abi"
  rm -rf "$build_dir"
  mkdir -p "$build_dir"
  "$CMAKE_BIN" -S "$OPUS_DIR" -B "$build_dir" \
    -G Ninja \
    -DCMAKE_MAKE_PROGRAM="$NINJA_BIN" \
    -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN" \
    -DANDROID_ABI="$abi" \
    -DANDROID_PLATFORM="android-$ANDROID_API" \
    -DANDROID_NDK="$ANDROID_NDK_ROOT" \
    -DANDROID_STL=c++_static \
    -DCMAKE_BUILD_TYPE=Release \
    -DOPUS_ROOT="$OPUS_ROOT" \
    -DBEAMIO_OPUS_BUILD_SHARED=ON \
    -DBEAMIO_OPUS_BUILD_SMOKE=OFF \
    -DBEAMIO_OPUS_BUILD_GLUE=ON \
    -DBEAMIO_OPUS_DETERMINISTIC=ON \
    -DBEAMIO_OPUS_FIXED_POINT=ON
  "$CMAKE_BIN" --build "$build_dir" --parallel --target beamio_opus beamio_opus_java_glue
  local name
  for name in libbeamio_opus libbeamio_opus_jni; do
    local raw="$build_dir/$name.so"
    local tmp="$build_dir/$name.so.stripped"
    local out="$OUT_DIR/${name}-$abi.so"
    if [[ ! -f "$raw" ]]; then
      echo "BUILD_FAIL missing $raw" >&2
      exit 1
    fi
    # Post-link order is fixed: strip debug first, then drop .comment.
    "$STRIP_BIN" --strip-debug -o "$tmp" "$raw"
    "$OBJCOPY_BIN" --remove-section=.comment "$tmp" "$out"
    align_check "$out"
    echo "BUILT $(sha256_of "$out") $out"
  done
}

for abi in arm64-v8a armeabi-v7a x86_64; do
  echo "=== build $abi ==="
  build_abi "$abi"
done

# --- Compare with the pin file (chat/src/main/jniLibs paths relative to the repository root) ---
python3 -I -B - "$PIN_FILE" "$OUT_DIR" "$REPO_ROOT" <<'PY'
import hashlib, os, sys
pin_file, out_dir, repo = sys.argv[1:4]
pins = {}
for line in open(pin_file, encoding="utf-8"):
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    digest, rel = line.split(None, 1)
    pins[rel.strip()] = digest.lower()
bad = 0
for abi in ("arm64-v8a", "armeabi-v7a", "x86_64"):
    for name in ("libbeamio_opus", "libbeamio_opus_jni"):
        rel = "chat/src/main/jniLibs/%s/%s.so" % (abi, name)
        built = os.path.join(out_dir, "%s-%s.so" % (name, abi))
        got = hashlib.sha256(open(built, "rb").read()).hexdigest()
        want = pins.get(rel)
        status = "PIN_MATCH" if want == got else ("PIN_MISSING" if want is None else "PIN_DIFFERS")
        if want is not None and want != got:
            bad += 1
        print("%s %s %s" % (status, got, rel))
sys.exit(1 if bad else 0)
PY
echo "BUILD_DONE out=$OUT_DIR"
