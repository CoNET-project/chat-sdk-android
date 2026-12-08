# Call-key verdict vectors, v3: source

- Repository: CoNET-project/beamio-UI, branch `main`
- Full source commit: `0fe3e4aa1ef5a1cbcf8493e46cea01463f5b1cea`
- `callKeyVectorKeys.v3.json` is a byte-identical copy of the shared v3 set, not edited here.
- `callKeyVectors.v3.test.ts` is the `0fe3e4aa` copy with one local change: its FC-74 expectation (lines 161 to 163) is `deny_mismatch`, as in beamio-UI commit `1e70cc9f`. No other line changed, so this file is not byte-identical to an upstream commit.
- `firstContactChainTrust.v3.json` is taken from beamio-UI branch `fix/fc74-deny-vector`, commit `b32685d0c39251fd3691941b836c0ad9dc3e4c41` (not pushed). It makes FC-74 expect `deny_mismatch` (RSA is outside the verifiable set). This is a local full-run basis only; repin it to the beamio-UI `main` push head before any formal build.

| File | sha256 |
|---|---|
| `firstContactChainTrust.v3.json` | `0ffa356662c2c37e69347eed620d12633a0fec11efed58a3e282f8f9927841fe` |
| `callKeyVectorKeys.v3.json` | `d95e4d4a6517b80db115b7bcce4d9b34959446d99078bbc94230ff43fe03b5c3` |
| `callKeyVectors.v3.test.ts` | `15ed6f4b38210263da9047b555f637cb079b88c534d101faf79ab7e050753208` |

JSON files cannot carry a header comment without changing their checksum, so the source commit is recorded here and in the header of the Android runner `CallKeyVectorsV3Test.kt`.

The folder sits outside the Gradle resource directories on purpose: a copy made with `cp` keeps the read-only mode of its source, and Gradle cannot overwrite such a copy in its build output on the next run.
