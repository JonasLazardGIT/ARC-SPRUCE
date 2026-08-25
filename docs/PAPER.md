# Protocol and paper alignment

This document maps SPRUCE to **“ARC-SPRUCE: Post-Quantum Blind Signatures and
Anonymous Rate-Limiting Credentials.”** The manuscript is authoritative for
the definitions and claims. The artifact is an executable realization of the
Section 5 compiled hidden-nonce statement and the Section 6 implementation.

## Section map

| Paper section | Executable stage | Main command |
| --- | --- | --- |
| Section 3, “Blind Signatures” | Public setup, NTRU key generation, holder commitment, pre-sign proof, issuer verification/signing, holder finalization | `spruce issue …` |
| Section 4, “From Blind Signatures to ARCs” | Creation and replay-aware verification of a rate-limited presentation | `spruce show create/verify` |
| Section 5, “Encoding Relations for SmallWood” | Compiled issuance and showing relations and their canonical proof encodings | `issue prove`, `show create/verify`, `profiles run` |
| Section 6, “Concrete Parameters and Implementation” | Retained catalog, concrete backends, live benchmarks, accepted results | `profiles list/benchmark`, `results validate` |

`workflow.Engine` is the artifact’s supported Go integration surface. The
one-shot `profiles run` command composes those same stages and adds mandatory
tamper- and replay-rejection checks; it is not a second protocol.

## Formal and compiled relation scope

Section 4 gives the more abstract base relation in which the nonce appears in
the public statement. The measured executable uses the accepted Section 5
compiled relation:

- Hidden inputs include the holder nonce and the credential witness material.
- Public inputs include the derived rate-limiting tag, the presentation
  context, and the profile-bound statement data.
- The nonce is never serialized in the public presentation.

The two formulations support the same paper narrative but do not expose the
same statement interface. The artifact therefore makes no claim of
byte-for-byte proof or statement identity between them. Its proof,
presentation, and benchmark claims are scoped to the compiled hidden-nonce
statement.

Profile manifests bind the relation, layout, public/hidden-input split, proof
geometry, transcript domains, security policy, codecs, and deterministic
maxima. Worker counts and backend choices are operational metadata and never
enter the transcript.

## Section 6 timing boundaries

- Issuance construction is the issuance proof-building call.
- Showing cold preparation is `proof_prepare` and is reported separately.
- Showing construction is `proof_core`.
- Showing verification is the external verifier call.
- Setup, key generation, signing, encoding, decoding, and self-verification
  remain separately identifiable.

The immutable accepted JSON retains an older combined
`showing_proving_ms` value. The timing supplement supplies the exact
preparation/construction split. The renderer never places that combined value
beside LaZer’s `p2_prover.prove()` as though the boundaries were identical.
User-facing sizes use decimal KB (`1 KB = 1000 bytes`); JSON retains bytes.

## Claim-to-evidence map

| Paper claim | Versioned artifact evidence | Validation |
| --- | --- | --- |
| Exact seventeen concrete profiles and maxima | `credential/profile_catalog.go` plus independent locked fixtures | `make check`; `spruce profiles list` |
| Issuance and showing correctness | Positive workflow tests and complete one-shot lifecycle | `spruce profiles run …` |
| Tamper and replay rejection | Negative tests and one-shot rejection gates | lifecycle text/JSON; `make check` |
| Portable/native protocol identity | Fixed-entropy canonical-artifact tests | portable/native tagged test runs |
| Accepted Section 6 measurements | `results/accepted.json` and timing supplement | `spruce results validate` |
| Raw accepted-run provenance | Relative report paths and SHA-256 values in the supplement | `results validate --evidence …` |

## Profile catalog

`credential.Profiles()` is constructed from one ordered seventeen-entry
catalog. Each entry binds its ID, security target, operating goal, geometry,
policy, manifest identity, and deterministic maxima. Runtime lookup, terminal
listing, accepted-result validation, and fixed-entropy sweeps consume it.
Independent regression fixtures lock every digest and maximum.

The `size`, `balanced`, and `speed` goals trade communication against runtime
within a target. `bq96-32-high-grinding` and `wf128-high-grinding` are
experimental variable-time operating points with long-tailed searches and no
hard runtime bound. They do not introduce a new security claim.
