# Android SDK Voice V4 candidate

This branch starts at `7884a017df3b60590c9857da5eb035c042d45b6c`. It is a local implementation candidate. It has not been pushed, tagged, published, or integrated into an Android shell.

The frozen source is `beamio-chat-sdk/spec/voice-v4/CONTRACT-V4.md` at `7ba4d8f8913a1b3962e7fa879a9af63888e735aa`. A read-only copy is under `chat/src/test/resources/voice-v4/`; the `SHA256SUMS` file hash is `a1d91ac34647cf9c8240858d316490e0b17f8a5417a0f7de934436607c1c1807`. Only the interface owner may change these vectors.

## SDK changes

- The page bridge handles `voiceEphemeralPrepare` and `voiceEphemeralForget`. The native host calls `voiceEphemeralTempSig` and `voiceEphemeralDecryptInner` directly. Prepared material is process memory only, bound to the current account and exact lowercase 32-hex sid. Concurrent or repeated Prepare does not replace the original key; account changes and identity clear erase it.
- `VoiceV4Wire` validates closed offer/accept fields, canonical EIP-191 signatures, four channel authorizations and four callee payments. The locked-screen API `VoiceOfferDecrypt.decryptVerifiedV4Offer` checks both the outer chat envelope and inner offer before returning a verified identity. An accept must be checked with the retained offer through `VoiceV4Wire.verifyAccept`.
- Plain outgoing call signaling and native preconnection observations are gated to V4. The host calls `voiceV4MarkActive`/`voiceV4MarkEnded` so a late chat `voice_end_v1` cannot end an active call. Generic `mailboxCommand`/`ownMailboxCommand` reject `voice*` commands locally; the legacy `voiceFrame` bridge no longer sends V1 metadata. The protected callback inner message continues through the ordinary chat route after temporary-PGP encryption by the caller of that route.
- `VoiceV4EndFrameGate` verifies the bound peer, call/session, CVC2 direction, EIP-191 signature, time and strictly increasing control seq before yielding a one-time immediate-end action. `VoiceV4Cvc2Header` reads the existing 24-byte decrypted header's seq at offsets 4–7 and deduplicates media within a bounded reorder window. Media transport, SSE reconnection and Telecom teardown remain Android host responsibilities.
- Release hello retains the existing 17 Android names and appends only `voiceCallV4`; `nativeApp` is still read from the running host's `PackageManager` at each hello.

## Integration and release gates

The Android host's current separate offer verifier differs from the frozen vector: it allows a wider `callId` and fixes a different `codec`. The host integration must use the frozen V4 rules and call the SDK's full accept verifier with the same verified offer. The host must invoke the end-frame gate's immediate cleanup action, forget every locally held sid, implement HTTP/SSE CVC2 transport and the approximately 25-second dual-condition loss fallback. A new SDK hello alone does not establish those host behaviors.

The provisional control `at` window is 30 seconds past / 5 seconds future in one place, pending measured `T_sys` and new boundary vectors. The CVC2 seq position is the existing header offset 4–7; the proposed extra four-byte prefix is not implemented pending a shared artifact check. Neither value is a production protocol sign-off.

The package is not ready for publication until PWA-first release order, Android shell integration, cross-platform and cold-start tests, and the remaining contract parameters are accepted. The plain send path uses the existing HTTP route; no WebSocket transport was added.

## Local validation

- Offline `:chat:testDebugUnitTest`: 3,088 tests, 0 failures, 0 errors, 10 skipped (baseline: 3,068 / 0). Frozen vector checksum: 11 / 11 OK, manifest SHA256 as above.
- Offline `:chat:assembleDebug` passed. The locally generated `chat-debug.aar` SHA256 is `76369f84d9093d6708fe4bbbbe3aaa9ec97e7f23ec6bea0c66581027160bce72`. This is a disposable build artifact, not a release.
- The AAR embeds the same `ws-guard.js` and `ethers.umd.min.js` bytes as the tested source. The controlled local negative probe observed one connection without the guard, then zero for direct WebSocket and zero for `ethers.WebSocketProvider` with the guard. The offline Gradle runtime dependency tree has no WebSocket package; the bundled ethers code still contains its blocked WebSocket path.
