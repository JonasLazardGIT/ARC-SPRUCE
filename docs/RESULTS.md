# Accepted results and reproduction

This document connects the artifact evidence to Section 6, “Concrete
Parameters and Implementation,” of **“ARC-SPRUCE: Post-Quantum Blind
Signatures and Anonymous Rate-Limiting Credentials.”**

## Three evidence levels

1. **Live smoke measurements.** `profiles run` and `profiles benchmark` use
   the current machine and report their actual backend, worker count, timings,
   and verification gates. They test the artifact but are not accepted paper
   results.
2. **Accepted Section 6 measurements.** The history-free package contains the
   immutable accepted aggregates and a timing-boundary supplement. These are
   sufficient to reproduce `results.md` exactly.
3. **Full raw-report revalidation.** After deanonymization, the original 119
   byte-identical lifecycle reports can be supplied to `--evidence` for
   per-report hashing and rederivation. They are omitted during anonymous
   review because historical absolute paths inside those immutable files are
   identifying; rewriting them would invalidate their recorded hashes.

## Accepted provenance

- Source commit: `a9f8754c382130e8a1c14a6035c291121d7ff671`
- Campaign: `publication-native-leaf-m5-pro-a9f8754`
- Campaign manifest SHA-256: `8bae902c9b24a33ce236c54f0af4a9a76c5d0c2177ace38529c695a7be695b14`
- Accepted JSON SHA-256: `7b4d8cd95cc8ceda8b6f2dac5456354b2e67e42a04396873f46c57c0c82a7577`
- Machine: Apple M5 Pro; 15 workers; Go 1.26.5
- Backends: `arm64-sha3`, `arm64-neon-u32x4`,
  `arm64-neon+xkcp-shake256x4`
- Policy: seven fresh-process cold-start lifecycles per profile, no warm-ups
- Total: 17 profiles and 119 lifecycles

`results/accepted.json` remains byte-identical to the accepted campaign and
primarily stores the older combined showing boundary.
`results/accepted-timing-boundaries.json` supplies exact `proof_prepare` and
`proof_core` values, relative evidence paths, and report hashes. It is bound
to the accepted JSON, campaign manifest, source commit, and campaign ID.

The supplement also records supporting averages across all 119 runs:
1,214.5 ms for issuer NTRU key generation and 281.5 ms for the message-signing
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

To check the original reports after they are released:

```sh
./bin/spruce results validate \
  --repository . \
  --evidence /path/to/accepted-native-campaign
```

This additionally rehashes and strictly decodes all 119 reports, rederives
their timing split, and recomputes both supporting averages. Raw workspaces
remain outside the source artifact.

## Comparison and limits

The matched WF128-balanced LaZer comparison is separate evidence. Its summary,
independent-validation, and artifact-digest SHA-256 values are respectively
`304213225b0fb8d60e46a97f208e4da1a12bbc44b36f0c9058c89df078afdb3d`,
`6df8faca50d10129018316cfe3f9ed058735042877bca017cd935f8bef3e4609`,
and `9342437124bd702562eb8f4385076c4c17edaa675f06ed8dd94faaab253aab4b`.
The comparison’s different relation, functionality, security scope, and
timing boundaries must remain explicit.

Cleanup and Docker smoke tests never replace the accepted evidence. Docker
and `make portable` use the portable backend and cannot reproduce the native
M5 Pro latency. No emulated result supports a performance claim.
