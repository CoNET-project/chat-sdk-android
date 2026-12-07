# Call-key verdict vectors, v3: source

- Repository: CoNET-project/beamio-UI, branch `main`
- Full source commit: `0fe3e4aa1ef5a1cbcf8493e46cea01463f5b1cea`
- The three files in this folder are byte-identical copies of the shared v3 set. They are not edited here, and their expectations are not changed.

| File | sha256 |
|---|---|
| `firstContactChainTrust.v3.json` | `e0e8702a7a5fa1c45160fc522287cae0967570363e9d57f67fceccb83290c728` |
| `callKeyVectorKeys.v3.json` | `d95e4d4a6517b80db115b7bcce4d9b34959446d99078bbc94230ff43fe03b5c3` |
| `callKeyVectors.v3.test.ts` | `157b3089fb7102efcfb9b43e001f26b5244bbd9cea8f75a5ad4cdb9f4790d43e` |

JSON files cannot carry a header comment without changing their checksum, so the source commit is recorded here and in the header of the Android runner `CallKeyVectorsV3Test.kt`.

The folder sits outside the Gradle resource directories on purpose: a copy made with `cp` keeps the read-only mode of its source, and Gradle cannot overwrite such a copy in its build output on the next run.
