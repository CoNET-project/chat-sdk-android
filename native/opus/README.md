# native/opus: libbeamio_opus and libbeamio_opus_jni for the Android SDK

Builds the two JNI libraries that `chat/src/main/jniLibs/<abi>/` ships:

- `libbeamio_opus.so`: Opus core wrapper (`jni/beamio_opus_jni.c`) linked with upstream libopus 1.6.1.
- `libbeamio_opus_jni.so`: Java glue for `network.conet.chat.opus.BeamioOpusNative` (`jni/beamio_opus_java_jni.c`), linked against `libbeamio_opus.so`.

ABIs: `arm64-v8a`, `armeabi-v7a`, `x86_64`. Provenance and per-file hashes: `SOURCE.md`, `upstream/opus-1.6.1.SHA256SUMS`.

## Rebuild

Requirements: Android SDK with NDK `27.3.13750724`, CMake `3.22.1` and Ninja `1.10.2` under `$ANDROID_SDK_ROOT/cmake/3.22.1/bin/`. No network access is needed.

```sh
ANDROID_SDK_ROOT="$HOME/Library/Android/sdk" \
OPUS_TARBALL=/path/to/opus-1.6.1.tar.gz \
OPUS_BUILD_DIR=/path/to/empty-build-dir \
bash native/opus/scripts/build-android.sh
```

- `OPUS_TARBALL` is optional. If set, its sha256 must be `6ffcb593207be92584df15b32466ed64bbec99109f007c82205f0194572411a1`, and every file of the in-repo subset is compared with a fresh extraction.
- `OPUS_BUILD_DIR` must be outside the repository. Use a new, empty directory for each clean build. Default: `${TMPDIR:-/tmp}/beamio-opus-build`.
- Outputs are written to `$OPUS_BUILD_DIR/out/<name>-<abi>.so`, then compared with `expected-libbeamio-opus.sha256`. The script exits non-zero on any mismatch and does not touch `chat/src/main/jniLibs`. Copy verified outputs there by hand.

The script pins `SOURCE_DATE_EPOCH=1768348800`, API 24, post-link `llvm-strip --strip-debug` then `llvm-objcopy --remove-section=.comment`, and checks PT_LOAD alignment of at least 0x4000 for both ELF classes.

## Layout

- `CMakeLists.txt`: opus option set (locked), shared `beamio_opus`, glue target `beamio_opus_java_glue` (output `beamio_opus_jni`).
- `cmake/celt_pitch_xcorr_neon_shim.c`: ARM fixed-point shim, compiled into the opus target.
- `jni/`: core wrapper and Java glue, with `beamio_opus_jni.h`.
- `upstream/opus-1.6.1/`: build-used subset of the upstream tree, with the manifest `upstream/opus-1.6.1.SHA256SUMS`.
- `scripts/build-android.sh`: entry point.
- `expected-libbeamio-opus.sha256`: digests of the six shipped libraries.
