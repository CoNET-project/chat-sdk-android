# network.conet:chat 0.2.34 — behaviour changes

Version 0.2.34 follows 0.2.33 (tag `v0.2.33`, commit `adeb371`). It is built locally and is not yet published: no Maven artifacts, no tag, no
README coordinate change. The change is the first identity of a new account, which 0.2.33 declared and built only in a QA build. The owner's decisions
are of 2026-12-02.

## The first identity is on in every build

- There is no build switch. `FIRST_IDENTITY` (`FirstIdentityCoordinator.kt`) is on; the QA property `chatIdentityStateEventsQa` and the
  `IDENTITY_STATE_EVENTS_QA` build field are removed.
- The capability `identity.first.status.v1` is declared in the formal hello, after `receipt.delivery.v1`.
- There is no emergency off switch and no quiet period. The first identity runs as soon as an account has no key on the device.

## How a new account gets its identity

1. The chain is read first: one CoNET public node (`rpc1.conet.network`, the primary of the default config; the same node that `pgpRestoreEvaluate`
   reads). Two nodes agreeing at one block are no longer required.
2. Only a successful read that says "no record" is a trusted absence. An RPC error, a timeout, an empty answer, a null answer, or a wrong chain id is
   unknown: the SDK retries and generates nothing.
   The 2026-12-02 follow-up applies the same single-node rule to the account registry and all other SDK chain reads, including account creation, migration, recovery, history and Guardian roster checks; a missing second endpoint no longer blocks registration checks.
3. A trusted absence generates a PGP key, stores it as pending, registers it (signed by the account key) and reads it back before it becomes the active key.
4. A registration on the chain is recovered from the chain backup (`AutoRecovery`). When the recovery cannot be done for a decided reason (no backup, a
   backup that does not open, or a backup key that does not verify against the registration), a new key replaces the registration (rotation). The
   registration is read back before the new key becomes active. Old messages encrypted to the replaced key are not readable; that is accepted.
5. A local key that cannot be used (a pending slot with a missing record or marker, a marker mismatch, an account mismatch, or an unreadable slot
   confirmed unrecoverable) is not waited on forever. The chain decides first: a trusted absence erases it and generates; a registration recovers
   (an account mismatch is renamed aside, not deleted). An unreadable slot is retried across starts and is judged dead only when its wrapping key is
   confirmed gone.

## Status events (`firstIdentityStatus`)

- States are unchanged: registering, registered, retry_later, identity_pending, failed.
- Counting failures (chain, route, submit, readback): retry_later for the first two windows (with `attempt` and `retryAfterMs`), then identity_pending.
  After identity_pending nothing else is sent for that account until it registers or fails (debounce).
- Silent waits (passcode not provided, not ready, busy): nothing for four minutes, then one identity_pending with reason `awaiting_unlock`.
- New reasons: `local_key_missing`, `local_key_unreadable`, `recovery_required`, `awaiting_unlock`, `rotated`.
- `registered` is sent only when the run did first-identity work (a submission or an activation). An already registered account that is only
  reconciled sends no event.

## Storage and performance

- The directory is synced after each vault write (rename) and removal. A pending key is written record, read back, marker, then metadata. A crash
  leaves no record, a record without its marker, a ready key without metadata (never submitted), or a complete key with its metadata.
- An existing account with no pending artifact is reconciled from the public identity snapshot in the full mode too, so it does not decrypt on every start.

## Unchanged in 0.2.34

- Passcode and account creation remain under the UI's control; a locked UI does not stop the first identity.
- The shared hello vector (`spec/chat-daemon-vectors.v1.json`) is a copy of the spec and is not edited here; the conformance test appends the new name until the
  spec is updated.
- iOS SDK is not changed by this release.
