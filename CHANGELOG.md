# Changelog

## 0.2.38

- Inbound chat lines are discarded whole when any nested layer has a `type` or `command` that starts with `voice` and is not one of the six call-signal types. `voice_message_v1` is allowed as a `type`. A discarded line is not stored, not acknowledged and raises no event.
- Nesting depth is not a reason to discard a line. The walk is bounded at 32 layers; a line that reaches that layer is discarded.
- A leading byte-order mark before JSON is skipped, so JSON behind it is read like any other.
- Base64 layers are decoded only with the standard alphabet.
- Inbound call signals (offer, accept, ringing, reject, timeout, end) pass one admission gate. The comparison of the signer with the inner sender is case-insensitive, so EIP-55 checksum addresses are accepted.
- Control frames (ringing, reject, timeout, end) are accepted inbound, and sent outbound, only for a call the SDK holds as preconnect. An offer is held once it is verified inbound or validly sent outbound. At most 1000 calls are held, and each expires with its offer. After a call becomes active, control frames for it are dropped.
- The six passcode-related native commands are no longer supported. This release removes the handlers of `passcodeProvision` and `passcodeUnlock`; `passcodeStatus`, `passcodeChange` and `passcodeDisable` now answer `unknown_command`. `nativeRepairProvide` has had no handler function since it was first listed (0.2.30); it keeps only a reply-only route that answers once with `unknown_command`. A name that is not in the bridge table is answered with the error `unknown_command`. `pwaWalletSync` is kept.
- The hello capability list is unchanged from 0.2.37. `sdkVersion` reports 0.2.38.
- Shared non-offer admission vectors: `chat/src/test/resources/voice-v4/vectors/wire/non-offer-admission-shared.json`, 28 cases, ASCII only.

## 0.2.37

- See repository history at tag `v0.2.37` / commit `0297231`.
