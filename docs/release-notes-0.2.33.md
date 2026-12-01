# network.conet:chat 0.2.33 — behaviour changes

Version 0.2.33 follows 0.2.32 (tag `v0.2.32`, commit `aa56cd0`). The changes below are the UI-owned mnemonic rules of the owner decisions
(2026-12-01). Decision numbers are the project's.

## Sync of the recovery phrase (`pwaWalletSync`)

- **Decisions 1, 2, 4 (r7).** The page owns the mnemonic and its passcode. A plaintext phrase is stored as sent and becomes the current account.
  A cipher is stored as sent. The SDK does not check a passcode, and the stored state never refuses a write.
- **Decision 3 (r7, r8).** The sequence number is correlation only. A sync is never refused for its order, and a non-integer sequence is not a refusal.
- **Decision 9 (r8).** On the sync path the only refusal is the trusted origin. A text that is not a phrase, an address that differs from the
  request, a passcode on a plaintext, an incomplete or malformed cipher, a cipher whose phrase belongs to another account, and extra key-like fields
  are stored or ignored. A cipher is stored in canonical field order.
- **Decision 9 (r10, review item 1).** A plaintext needs a phrase. A missing, non-string or blank `phrase` answers `bad_request` and writes nothing.
- **Decision 10 (r8).** After a successful commit the existing warm-up runs (wallet snapshot, public identity snapshot, K trigger).
- **Decision 11 (r8).** A phrase or cipher byte-identical to any stored version of the same account adds no file; the pointer moves to that version.
- **Decision 12.** Web-side behaviour (cold start and the first entry to Home). The SDK does not change.
- **Decision 13 (r9).** When a request carries a plaintext and a cipher, only the cipher is processed. The plaintext is not stored, not used, not echoed
  and not logged. A JSON `null` cipher answers `bad_request` and writes nothing.
- **Decision 7.** Older records are kept. The SDK deletes no set file.

## Pre-read (`nativeMnemonicPreread`)

- **Decision 3 (r8).** The stale-sequence refusal is removed; the trusted origin is the only refusal.
- **Decision 9 (r8).** The credential-name and phrase refusals are removed.
- **Decision 27 (r10).** The pre-read has no vault lock branch. A locked vault whose residue phrase verifies answers `ok` with the phrase. An absent
  store with no key record answers `confirmed_missing`. An unknown verdict stays `read_error`.

## Unchanged in 0.2.33

- The `pwaEmptySignal` sequence check and credential check. Their behaviour for non-integer or stale sequences is an open question for the project.
- The `passcodeProvision` refusal of an existing record (`already_set`); `passcodeChange` and `passcodeDisable` are not dispatched (`unknown_command`).

## Compatibility

Hosts must pair this AAR with the matching SDK commit. The SDK 0.2.32 still refuses requests that 0.2.33 accepts (a cipher beside a plaintext,
a passcode that is not six digits, extra key-like fields, and stale sequences). A host built against 0.2.33 must not be tested with the 0.2.32 AAR.
