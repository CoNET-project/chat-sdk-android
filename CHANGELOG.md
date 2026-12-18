# Changelog

## 0.2.54

- Inbound ordinary messages with a sendId are deduplicated by (recipient account, verified sender, sendId). A record is committed only after the copy is stored or delivered and acked; a copy that fails part way, or is refused or left unjudged, releases its in-flight mark so a later copy is not blocked.
- Bump the Android chat SDK version to 0.2.54. No tag is committed.

## 0.2.53

- Accept the `chatFileUpload` command for PDF and video files, and declare `chat.fileUpload.v1` in the hello capability list.
- Freeze checker also scans native C and header sources under `chat/src/main/cpp/` and the `ChatCrypto/ws-guard.js` file by exact path; rules and baseline unchanged.
- Bump the Android chat SDK version to 0.2.53. No tag and no Maven artifacts are committed.

## 0.2.52

- Rebuild the Opus native libraries from the in-repo `native/opus` sources; `libbeamio_opus.so` is byte-identical to the previous build, `libbeamio_opus_jni.so` is rebuilt (see `native/opus/SOURCE.md`).
- Freeze gate: third-party libopus sources under `native/opus/upstream/opus-1.6.1/` are exempt from the QA identifier scan only by hash manifest (`scripts/opus-upstream-manifest.json`); 13 public API entries approved; orphan `MediaRoute` removed.
- `sdkVersion` reports 0.2.52; the previous constant 0.2.45 was stale.
- Bump the Android chat SDK version to 0.2.52. No tag and no Maven artifacts are committed.

## 0.2.45

- Echo the shell's optional shellInst mark on the acknowledgement of the same request, from the send handlers and the entry only; group wallet refusal and storage not_ready answers carry the send's own mark.
- Bump the Android chat SDK version to 0.2.45.

## 0.2.44

- Start the chat listen from the mnemonic set when the wallet vault has no key; locked and unknown vault states still answer not_ready.
- Bump the Android chat SDK version to 0.2.44.

## 0.2.43

- Bump the Android chat SDK version to 0.2.43. No Maven artifacts are generated or published in this change.

## 0.2.42

- `sdkVersion` reports 0.2.42. The hello capability list is unchanged from 0.2.40.
- This version number skips 0.2.41 on purpose: a shell pin already used the label `0.2.42` for an AAR built from uncommitted sources at `3971229`. Formalising that same version in this repository keeps one coordinate for consumers and avoids publishing a third intermediate label.
- Repository tooling: freeze-check self-test fixture and the QA identifier list expect `VERSION_NAME` `0.2.42`.
- Version 0.2.42 is not tagged and no AAR for it has been published to Maven in this change.

## 0.2.40

- Voice V4 call path: require `relayArmor` on offer/accept channels, drop accept pay fields, and check ready keyIDs against the announced relay public keys.
- Relay public-key format check, mailbox-node exclusion, and infrastructure node-table membership check; failed checks surface as `relay_key_check_failed`.
- Admit a peer's `voice_end_v1` after answer when the four F7 conditions hold (signer, callId/sessionId, `to`, time window).
- Trust the chain Guardian node table per row and cross-check the storage root; decode `encodedKey` with the normalized Base64 rule (trim whitespace; drop one trailing character when length mod 4 is 1).
- Media entry selection uses `VoiceEntryPool` low-latency band rotation (A-1) instead of per-frame random entry.
- Shared Voice V4 vector pack updated; test helpers that reset Guardian watch state moved out of main sources.
- `sdkVersion` reports 0.2.40.

## 0.2.39

- The restore machine's test seams (crash points, external-write helper, counters and the observed machine) moved from the production source set to the shared acceptance source set. The production restore machine is intended to be behaviour-neutral; the counters are derived on the test side and checked against the shared vector.
- The shared pgp-bridge command vector (`spec/pgp-bridge-command-vectors.v1.json`) is synced to the PWA authoritative copy, sha256 `6cf803fd8f81039a8d78b23425e529e8e4784e5e9526f84b181d8d0cb8fe5de1`. The restore-evaluate result has no `failureClass`. For an unregistered chain record it is `undetermined` with code `not_ready`, `offerEntry` false and `uiKey` null. The test pins this digest.
- The bridge vector test's known-stale list is empty; every case in the vector must pass.
- `ShellRecord`'s `validPhraseOf` parameter no longer has a default value; production call sites pass it explicitly.
- `sdkVersion` reports 0.2.39. The hello capability list is unchanged from 0.2.38.
- Repository tooling: the freeze-check self-test fixture and the QA identifier list are updated for 0.2.39, and a stale comment in the first-identity event routing is corrected. These do not change SDK behaviour.
- Version 0.2.39 is not tagged and no AAR for it has been published to Maven in this change.

## 0.2.38

> Note: the `0.2.38` coordinates on Maven are not a reliable reference. Different AAR builds have been published under that version number. Use the source at tag `v0.2.38` and these notes as the reference for 0.2.38, not an artifact fetched under that version.

- Inbound chat lines are discarded whole when any nested layer has a `type` or `command` that starts with `voice` and is not one of the six call-signal types. `voice_message_v1` is allowed as a `type`. A discarded line emits only one info-level `event:log` entry; it is not stored, not acknowledged, and produces no message, receipt or UI event.
- Nesting depth is not a reason to discard a line. The walk is bounded at 32 layers; a line that reaches that layer is discarded.
- A leading byte-order mark before JSON is skipped, so JSON behind it is read like any other.
- Base64 layers are decoded only when, after whitespace is removed, they use the standard alphabet with `=` padding and a length that is a multiple of four. Whitespace is removed before decoding: at least the ASCII whitespace characters (space, TAB, LF, CR, VT and FF); the Android implementation also removes some non-ASCII space characters. A value that does not meet these rules, or whose decoded bytes are not valid UTF-8 or not a JSON object or array, is treated as an ordinary string and is not discarded for that reason.
- Inbound call signals (offer, accept, ringing, reject, timeout, end) pass one admission gate. The comparison of the signer with the inner sender is case-insensitive, so EIP-55 checksum addresses are accepted.
- Control frames (ringing, reject, timeout, end) are accepted inbound, and sent outbound, only for a call the SDK holds as preconnect. An offer is held once it is verified inbound or validly sent outbound. At most 1000 calls are held, and each expires with its offer. After a call becomes active, control frames for it are dropped.
- The six passcode-related native commands are no longer supported; each answers `unknown_command`. Three of them were registered bridge commands in 0.2.37 and are removed in this release: `passcodeProvision`, `passcodeUnlock` and `passcodeStatus`. The handlers of `passcodeProvision` and `passcodeUnlock` are deleted. `passcodeChange` and `passcodeDisable` were not registered in 0.2.37 either, and their answer is unchanged. `nativeRepairProvide` was not in the bridge table in 0.2.37 and its behaviour is unchanged: it has had no handler function since it was first listed (0.2.30), and it keeps only a reply-only route that answers once with `unknown_command`. A name that is not in the bridge table is answered with the error `unknown_command`. `pwaWalletSync` is kept.
- The hello capability list is unchanged from 0.2.37. `sdkVersion` reports 0.2.38.
- Shared non-offer admission vectors: `chat/src/test/resources/voice-v4/vectors/wire/non-offer-admission-shared.json`, 32 cases, ASCII only.
- A stored phrase record without a canonical address field is treated as holding no phrase, so the wallet status is no longer reported `unlocked` for it.
- An inbound call control (end, timeout, reject, ringing) is delivered only when its signal is in the signed `text` of the chat line; a control object held in any other field of the line is ignored.

## 0.2.37

- See repository history at tag `v0.2.37` / commit `0297231`.
