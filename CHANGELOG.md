# Changelog

## 0.2.38

- Discard inbound chat lines whose `type`/`command` is a `voice*` name outside the six call-signal types (aligned with iOS `BeamioVoiceMailboxGuard`). Keep `voice_message_v1`.
- Shared product gate `VoiceV4InboundAdmission.admit` used by inbound handle path and three-SDK vectors (protocol 5A). Control frames require a retained preconnect callId/sessionId; never-retained ids are dropped. Accept inbound remains shape-only; host `verifyAccept` stays outside SDK inbound.
- Retained-call registry in `VoiceV4CallStage` (cap 1000, expiry from offer `expiresAt`) filled on verified outbound/inbound offers.
- Shared vectors `non-offer-admission-shared.json`: 5 positive / 10 negative cases with per-case `layer` (`sdk_inbound` | `host_accept`).
- Hello remains 19 capabilities; no passcode capability.

## 0.2.37

- See repository history at tag `v0.2.37` / commit `0297231`.
