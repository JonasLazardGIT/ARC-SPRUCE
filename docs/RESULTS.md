# Accepted results and reproduction

This document connects the artifact evidence to Section 6, “Concrete
Parameters and Implementation,” of **“ARC-SPRUCE: Post-Quantum Blind
Signatures and Anonymous Rate-Limiting Credentials.”**

## Four evidence levels

1. **Live smoke measurements.** `profiles run` and `profiles benchmark` use
   the current machine and report their actual backend, worker count, timings,
   and verification gates. They test the artifact but are not accepted paper
   results.
2. **Accepted Section 6 measurements.** The history-free package contains the
   immutable accepted aggregates and a timing-boundary supplement. These are
   sufficient to reproduce `results.md` exactly.
3. **Published per-run evidence.** `evidence/native-m5-pro` contains the
   byte-identical campaign manifest and 17 byte-identical `measurement.json`
   reports (seven runs each). It also contains 119 explicitly labelled
   path-relativized lifecycle derivatives for rederiving the detailed timing
   split. The exact measurement reports retain combined timings, sizes, memory
   measurements, and recorded artifact hashes.
4. **Original lifecycle revalidation.** After deanonymization, the 119
   byte-identical original lifecycle reports can be supplied to `--evidence`
   for original-hash verification. During anonymous review, the published
   manifest preserves each original SHA-256 commitment alongside the SHA-256
   of its path-relativized derivative.

## Accepted provenance

- Source commit: `2dc8b76cad1468ea5f8f2c5fcd4e92f070aff97d`
- Campaign: `publication-native-leaf-m5-pro-2dc8b76`
- Campaign manifest SHA-256: `d721550deda3a0ffa1e6fdfcdb375b3f58279d1dac3031d858a2559a54ab3a91`
- Accepted JSON SHA-256: `544a0c278904640430db8f49e072d44737eb845d204d108ee561494cfce6a135`
- Machine: Apple M5 Pro; 15 workers; Go 1.26.5
- Backends: `arm64-sha3`, `arm64-neon-u32x4`,
  `arm64-neon+xkcp-shake256x4`
- Policy: seven fresh-process cold-start lifecycles per profile, no warm-ups
- Total: 17 profiles and 119 lifecycles

`results/accepted.json` remains byte-identical to the accepted campaign and
primarily stores the older combined showing boundary.
`results/accepted-timing-boundaries.json` supplies exact `proof_prepare`,
`proof_core`, and `external_verifier_core` values, relative evidence paths,
and report hashes. It is bound to the accepted JSON, campaign manifest, source
commit, and campaign ID. The complete external-verifier measurement remains a
separately labelled operational boundary in the accepted aggregates.

`evidence/native-m5-pro/path-relativization-manifest.json` identifies the 17
transformed JSON fields (15 artifact locators, `result.output_dir`, and
`result.report`) and maps every original lifecycle-report hash to its published
hash. Each replacement is the original path relative to the campaign root.
The original bytes are not present, so the anonymous artifact cannot by itself
prove that a derivative differs from its original only in those fields.

The supplement also records supporting averages across all 119 runs:
1,218.4 ms for issuer NTRU key generation and 281.0 ms for the message-signing
call. These are supporting lifecycle values, not profile-dependent SmallWood
construction metrics.

## Reproduce the checked-in table

```sh
make portable
./bin/spruce results validate --repository .
make results
```

Validation strictly decodes both inputs, verifies their hashes and schemas,
checks catalog order and manifest identities, confirms the source/campaign
provenance and supporting averages, recomputes medians and MAD, and requires
`results.md` to be the exact deterministic rendering.

To validate the evidence included during anonymous review:

```sh
./bin/spruce results validate \
  --repository . \
  --evidence ./evidence/native-m5-pro
```

This additionally rehashes and strictly decodes all 17 byte-identical
measurement reports and all 119 published derivatives, recomputes the
measurement medians and MADs, cross-checks their shared lifecycle fields,
rederives the timing split, and recomputes both supporting averages. The
allocation, peak-RSS, and artifact-digest observations occur only in the exact
measurement reports; they are not independently present in the lifecycle
derivatives. After release, the same flag accepts the byte-identical original
campaign and verifies the original lifecycle hashes. Raw workspaces and
private cryptographic state remain outside the source artifact.
