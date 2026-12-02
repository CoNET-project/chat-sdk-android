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
3. A trusted absence generates a PGP key only when no existing private-key source needs preservation. The pending key, route and submission intent
   are read back before POST. A readable pending key with missing metadata is reused after reconciliation; a usable legacy key with an explicit
   matching account owner is registered as the original key. Neither is deleted to make a new key.
   A K-only account with a trusted absence imports its original private key into pending only after its account owner, public ring, private ring and
   local challenge signature are verified. An uncertain read or signature retries without POST; a definitively invalid K is retained in the
   encrypted store before normal first generation. The same valid-key import path applies to an owned legacy copy.
4. A registration is recovered from K, the legacy store, a readable pending key or the chain backup. Every candidate is checked against the registered
   account, fingerprint and subkey, then signs a fresh challenge. A temporary read, sign or verification fault keeps recovery undecided.
5. Rotation requires every source to be ruled out and is bound to the old registered identity and backup digest. Old rotation metadata grants no
   overwrite authority. The target and backup are reread before submission; a changed target returns to recovery. A successful replacement is read
   back on the original route before activation. The old encrypted K is retained before its mirror is replaced.
6. An incomplete or unreadable pending slot is preserved and retried. A chain absence alone does not prove its private key was never used.

## Status events (`firstIdentityStatus`)

- States are unchanged: registering, registered, retry_later, identity_pending, failed.
- Counting failures (chain, route, submit, readback): retry_later for the first two windows (with `attempt` and `retryAfterMs`), then identity_pending.
  After identity_pending nothing else is sent for that account until it registers or fails (debounce).
- Silent waits (passcode not provided, not ready, busy): nothing for four minutes, then one identity_pending with reason `awaiting_unlock`.
- New reasons: `local_key_missing`, `local_key_unreadable`, `recovery_required`, `awaiting_unlock`, `rotated`.
- `registered` is sent only when the run did first-identity work (a submission or an activation). An already registered account that is only
  reconciled sends no event.
- `failed` is reserved for a definite server 4xx. A conflict returns to recovery, and a local signing fault retries. Events held before sink
  installation, or rejected by a throwing sink, are replayed after the sink is installed.

## Storage and performance

- The directory is synced after each vault write, isolation rename and removal. A pending key is written record, read back, marker, route metadata,
  then submission intent. Its metadata, active key and K mirror are read back before cleanup. A failed boundary retains usable key material.
- An existing account with no pending artifact is reconciled from the public identity snapshot in the full mode too, so it does not decrypt on every start.
- An ambiguous POST is reconciled on the same pending key and route before a later retry. This local reread does not provide an atomic cross-device
  compare-and-set; another device can still change the registration after the last check.
- If the final chain read before POST finds a different registration, the pending private key remains and recovery takes over. A cold restart after
  an interrupted import resumes the same key from the durable pending record.

## Review fixes after the first candidate

- The single-node JSON-RPC transport uses a unique request id and accepts only a matching id, `jsonrpc: "2.0"`, and exactly one of `result` or
  `error`. ABI strings require a word-aligned offset after the response head and a bounded length. A malformed complete-length response is unknown,
  never a confirmed absence. An absent AddressPGP record must have empty fields; a present record must have a public key.
- A usable legacy or K private key remains the identity when saved public metadata disagrees. The SDK derives the public key and subkey from the
  private key, verifies a local challenge, repairs the encrypted K metadata after preserving its previous value, and imports the original key.
  An uncertain cryptographic operation retries. Inbound decryption tries the active key when the shipped legacy key is not the recipient.
- If a rotation stops after writing its pending key but before writing metadata, a restart first offers recovery. A later definitive rotation
  decision binds the same pending key to the current registered fingerprint, subkey and backup digest as `kind=rotate`, reads the metadata back,
  and resumes the existing rotation submission. No orphan is submitted as a first registration against an existing chain identity.

## Unchanged in 0.2.34

- Passcode and account creation remain under the UI's control; a locked UI does not stop the first identity.
- The shared hello vector (`spec/chat-daemon-vectors.v1.json`) is a copy of the spec and is not edited here; the conformance test appends the new name until the
  spec is updated.
- iOS SDK is not changed by this release.
