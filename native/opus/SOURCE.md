# Source note: native/opus

| Item | Value |
|---|---|
| Package | libopus (Xiph.Org) |
| Version | 1.6.1 |
| Tarball | `opus-1.6.1.tar.gz` |
| Tarball SHA-256 | `6ffcb593207be92584df15b32466ed64bbec99109f007c82205f0194572411a1` |
| License | BSD-3-Clause, see `upstream/opus-1.6.1/COPYING` |
| Subset | 394 files of the upstream tree (`upstream/opus-1.6.1.SHA256SUMS`), the union of: the compile dependency records of the origin build (212 files), the configure inputs (`CMakeLists.txt`, `config.h.in`, `package_version`, `COPYING`, `opus.pc.in`, `configure.ac`, `Makefile.am`), the whole `cmake/` directory, all root `*.mk` source lists, and the files those lists name (366) |
| Subset check | each file is byte-identical to the same path in a fresh extraction of the tarball (checked during the r10 rebuild) |
| Repo-owned files | `CMakeLists.txt`, `cmake/celt_pitch_xcorr_neon_shim.c`, `jni/beamio_opus_jni.c`, `jni/beamio_opus_jni.h`, `jni/beamio_opus_java_jni.c`, `scripts/build-android.sh`, `README.md`, `SOURCE.md`, `expected-libbeamio-opus.sha256` |

## Differences from the origin build (commit 56c2f438 and worktree `Android/aseam-shell-20261209`)

1. Origin tree: the opus `CMakeLists.txt`, shim, JNI and scripts were not in the SDK repo; they were rebuilt from `native/opus` of the Android shell worktree (pinned in its commit `2c052ee`). The glue source is `chat/src/main/cpp/beamio_opus_java_jni.c` (SDK package names `network.conet.chat.opus`), not the shell's `app/src/main/cpp` copy (`com.beamio.app`).
2. Float API: the origin CMake cache had `OPUS_ENABLE_FLOAT_API=ON`, and the iOS PROVENANCE text says "no float API in the codec path". The repo keeps the origin option, so the float API is compiled. **Decided (r10b, coordinator ruling for Peter):** keep the fixed build with `OPUS_ENABLE_FLOAT_API=ON`, float entry points compiled in. Reason: the core `libbeamio_opus.so` rebuilt from this repo is byte-identical to the committed, tested pieces (item 4), and that identity takes priority. The iOS PROVENANCE text describes iOS only; Android does not align to it.
3. Glue library: `libbeamio_opus_jni.so` committed in 56c2f438 is not byte-identical to the rebuild from this repo, although the exported symbol set (10 `Java_network_conet_chat_opus_BeamioOpusNative_*` names) is identical. The rebuilt glue has an extra `NEEDED libm.so`. The origin link command for the glue was not found in the origin trees examined. The rebuilt glue is shipped. **Decided (r10b):** accept the difference; the in-repo rebuild is the reference. The rebuilt glue has not run on a device; the host unit tests load the host library. Device-level coverage comes from the simulator four-hop run and the real-device pass, not from this recipe.
4. Core library: `libbeamio_opus.so` for all three ABIs is byte-identical to the committed files and to the pins in `expected-libbeamio-opus.sha256` of the shell worktree.
5. Tarball: the origin recipe downloaded or read the tarball from a cache path; this recipe requires `OPUS_TARBALL` to be a file, and never downloads.
