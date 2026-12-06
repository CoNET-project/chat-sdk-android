# network.conet:chat 0.2.38 — behaviour changes

Version 0.2.38 follows 0.2.37 (commit `0297231`). Scope is D91 / protocol 5A: discard unknown inbound `voice*` chat types, shared non-offer admission with retained-call binding, product/vector alignment, and D91 cont.5 removal of the six passcode bridge commands (plus UnlockForCall). No `wallet.passcode.v1` capability (J240).

## Unknown `voice*` type discard

- Before `BeamioConetChatCallSignal.classify`, inbound plaintext that names a `type`/`command` starting with `voice` (any case) and that is not one of the six call-signal types is dropped entirely: no store, no ACK, no app event (log only).
- The six kept call-signal types are unchanged: `voice_call_offer_v1`, `voice_call_accept_v1`, `voice_call_ringing_v1`, `voice_call_reject_v1`, `voice_call_timeout_v1`, `voice_end_v1`.
- `voice_message_v1` (chat voice bar) is not discarded by name, matching iOS `BeamioVoiceMailboxGuard`.

## Protocol 5A inbound admission

- Product function `VoiceV4InboundAdmission.admit` is the single gate for offer / accept-shape / preconnect control. `BeamioConetChatModule` inbound handling and shared vectors call the same function.
- Control frames (`reject` / `end` / `timeout` / `ringing`) are admitted only when `callId` and `sessionId` match an SDK-retained call that is still preconnect. Never-retained ids are rejected (`session`). After connect (`markActive`), inbound control for that call is dropped.
- Retained rows are written when an outbound offer passes `VoiceV4OutgoingGuard`, or when an inbound offer passes `verifyOffer` / verified decrypt. Cap 1000; expiry follows offer `expiresAt`.
- Accept at SDK inbound remains `acceptShape` only. Signer recovery stays on the host via `VoiceV4Wire.verifyAccept` (`layer: host_accept` in vectors).

## Shared vectors

- `chat/src/test/resources/voice-v4/vectors/wire/non-offer-admission-shared.json` — 5 positive and 10 negative cases, each with `layer` (`sdk_inbound` or `host_accept`). Hashed in `voice-v4/SHA256SUMS`. Regenerated only via committed Kotlin GenTest (`-Dvoice.v4.regen=true`).

## D91 cont.5 — passcode bridge removed

- Bridge commands removed: `passcodeProvision`, `passcodeUnlock`, `passcodeStatus`, `passcodeChange`, `passcodeDisable`, and UnlockForCall. Unregistered names answer `unknown_command` before the no-key gate.
- Kept: `pwaWalletSync`, IncomingCalls, PasscodeRecordStore cleanup, hello 19, `voiceV4Mark*`.

## J253 — inbound nest depth

- `BeamioVoiceInboundGuard` refuses at nested depth ≥ 8 (take-strict, aligned with iOS). Shared wire vectors include a depth-9 unknown `voice*` reject (`max_depth`) and a within-depth text accept.

## Hello

- Release capability list remains 19 names. No `wallet.passcode.v1`, no `shell.chat.local-first.v1`.
