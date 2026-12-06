# Changelog

## 0.2.38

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
