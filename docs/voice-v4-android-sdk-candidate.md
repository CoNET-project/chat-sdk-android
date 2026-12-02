# Android SDK Voice V4 candidate

This branch starts at `7884a017df3b60590c9857da5eb035c042d45b6c`. It is a local implementation candidate. It has not been pushed, tagged, published, or integrated into an Android shell.

The r2 frozen source is `beamio-chat-sdk/spec/voice-v4/CONTRACT-V4.md` at `f7bbfedd020e968efba7cbdb3d0bbbf3bf68e399`. The whole read-only copy is under `chat/src/test/resources/voice-v4/`; the `SHA256SUMS` file hash is `e881275d4bbdeb0ed330e91d698bdd0f29ffbeca9ea85af1440e2124974c5621`. Only the interface owner may change these vectors.

## SDK changes

- The page bridge handles `voiceEphemeralPrepare` and `voiceEphemeralForget`. The native host calls `voiceEphemeralTempSig` and `voiceEphemeralDecryptInner` directly. Prepared material is process memory only, bound to the current account and exact lowercase 32-hex sid. Concurrent or repeated Prepare does not replace the original key; account changes and identity clear erase it.
- `VoiceV4Wire` validates closed offer/accept fields, unique call/session/channel IDs, canonical EIP-191 signatures, four channel authorizations and four callee payments. The locked-screen API `VoiceOfferDecrypt.decryptVerifiedV4Offer` checks both the outer chat envelope and inner offer before returning a verified identity. An accept must be checked with the retained offer through `VoiceV4Wire.verifyAccept`.
- Plain outgoing call signaling and native preconnection observations are gated to V4. The host calls `voiceV4MarkActive`/`voiceV4MarkEnded` so a late chat `voice_end_v1` cannot end an active call. Generic `mailboxCommand`/`ownMailboxCommand` reject `voice*` commands locally; the legacy `voiceFrame` bridge no longer sends V1 metadata. The protected callback inner message continues through the ordinary chat route after temporary-PGP encryption by the caller of that route.
- `VoiceV4EndFrameGate` verifies the bound peer, call/session, CVC2 direction, EIP-191 signature, r2 60/5-second time window and strictly increasing control seq before yielding a one-time immediate-end action. `VoiceV4Cvc2Codec.decode` verifies the whole r2 literal (L, MAC over L and B, AES-GCM AAD, header, payloadLen and zero padding) before yielding media/control bytes. `VoiceV4Cvc2Header` reads the single seq at offsets 4–7 and deduplicates media within a bounded reorder window. Media transport, SSE reconnection and Telecom teardown remain Android host responsibilities.
- The page bridge ACK for Prepare is `{type:"ack",reqId,ok:true,result:{channel}}`; for Forget it is `{type:"ack",reqId,ok:true,result:{}}`. `TempSig` and `DecryptInner` remain in-process host APIs. The host must establish a pending answer and call `incomingCallBind` only after the system answer intent, before requesting PWA unlock; it must wait for the successful unlock ACK and restored UI answer intent before `incomingCallAuthorizeAnswer`, Prepare and accept signing.
- Release hello retains the existing 17 Android names and appends only `voiceCallV4`; `nativeApp` is still read from the running host's `PackageManager` at each hello.

## Integration and release gates

The Android host's separate verifier in local candidate `0242a55d8ef145c60f9d36e9d1edfd81b4467e82` now uses 32-hex IDs, strict integers and `opus`, but does not reject a channel sid equal to callId. The host integration must use the frozen V4 rules and call the SDK's full accept verifier with the same verified offer. The host must invoke the end-frame gate's immediate cleanup action, forget every locally held sid, implement HTTP/SSE CVC2 transport and the approximately 25-second dual-condition loss fallback. A new SDK hello alone does not establish those host behaviors.

The r2 control `at` window is 60 seconds past / 5 seconds future, inclusive, with signed boundary tests. The CVC2 seq is at the decrypted header offset 4–7; there is no second prefix. Cross-device clock, lock-screen wake and SSE delay still need measurement before release.

The package is not ready for publication until PWA-first release order, Android shell integration, cross-platform and cold-start tests, and the remaining contract parameters are accepted. The plain send path uses the existing HTTP route; no WebSocket transport was added.

## Local validation

- Offline `:chat:testDebugUnitTest`: 3,093 tests, 0 failures, 0 errors, 10 skipped (r1 candidate: 3,089 / 0). The r2 tests execute signed `at` boundary cases, CVC2 literal and malformed byte mutations, SSE B decryption, platform-specific hello order and bridge ACK shape. Frozen r2 vector checksum: 17 / 17 OK, manifest SHA256 as above.
- Offline `:chat:assembleDebug` passed. The locally generated `chat-debug.aar` SHA256 is `b62b67d84650f907201253d4663dc5ed837efeaa3d37a65083f478dd3ffb4d1f`. This is a disposable build artifact, not a release.
- The AAR embeds the same `ws-guard.js` and `ethers.umd.min.js` bytes as the tested source. The controlled local negative probe observed one connection without the guard, then zero for direct WebSocket and zero for `ethers.WebSocketProvider` with the guard. The offline Gradle runtime dependency tree has no WebSocket package; the bundled ethers code still contains its blocked WebSocket path.
