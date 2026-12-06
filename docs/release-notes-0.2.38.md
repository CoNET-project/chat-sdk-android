# network.conet:chat 0.2.38 — behaviour changes

Version 0.2.38 follows 0.2.37 (commit `0297231`). Scope is D91 / J243 only: discard unknown inbound `voice*` chat types and publish shared non-offer admission vectors. No passcode / `wallet.passcode.v1` work (J240).

## Unknown `voice*` type discard

- Before `BeamioConetChatCallSignal.classify`, inbound plaintext that names a `type`/`command` starting with `voice` (any case) and that is not one of the six call-signal types is dropped entirely: no store, no ACK, no app event (log only).
- The six kept call-signal types are unchanged: `voice_call_offer_v1`, `voice_call_accept_v1`, `voice_call_ringing_v1`, `voice_call_reject_v1`, `voice_call_timeout_v1`, `voice_end_v1`. Existing accept-shape and preconnect gates are unchanged.
- `voice_message_v1` (chat voice bar) is not discarded by name, matching iOS `BeamioVoiceMailboxGuard` (chat-sdk-ios `6f1abea`).

## Shared vectors

- Added `chat/src/test/resources/voice-v4/vectors/wire/non-offer-admission-shared.json` (TEST ONLY keys). Product-function unit tests evaluate all 14 cases. Like `offer-admission-shared.json`, this three-SDK file is outside `generate.mjs` / `SHA256SUMS` regeneration.

## Hello

- Release capability list remains 19 names. No `wallet.passcode.v1`, no `shell.chat.local-first.v1`.
