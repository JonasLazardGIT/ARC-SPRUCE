# Security and claim boundary

This document states the claim limits of the artifact for **“ARC-SPRUCE:
Post-Quantum Blind Signatures and Anonymous Rate-Limiting Credentials.”**

All seventeen retained profiles are CROM and proof-only. The artifact does not
claim QROM security or security for a complete credential system. Profile
goals alter proof geometry and cost, not the target's threat model.

## Profile policy

The four bounded-query targets interpret `Q=2^b` as one aggregate
random-oracle budget across the complete issuance-plus-showing game. WF128 is
a query work-factor profile rather than a bounded-residual profile. Protocol
frames bind ProfileID, manifest digest, phase, relation, layout, round, and
semantic purpose.

All profiles retain the reviewed SmallWood degree bound `d_Q=319`, ring degree
1024, exact Fiat–Shamir/hash/tape/salt widths, PRF parameters, radix policies,
proof maxima, and transcript framing. Manifest validation and regression tests
reject any unreviewed identity or parameter.

The ARC correctness gate uses ten field elements for the 96-bit targets and
thirteen for the 128-bit targets, satisfying the paper's output-space
cardinality premise. This is a parameter-consistency gate, not a proof that
Poseidon is a PRF.

## High grinding

`bq96-32-high-grinding` and `wf128-high-grinding` are experimental
variable-time profiles. Their expected Fiat–Shamir work is 199,168 trials for
issuance and 262,672 for showing, but independent geometric searches have a
long tail. These expectations are neither hard runtime bounds nor additional
security evidence.

## State and artifact safety

The holder's private nonce lies in `0..15` and is durably burned before proof
construction; a later failure does not restore it. Verification atomically
records the public tag and rejects replay. Canonical proofs, presentations,
public parameters, keys, and state bind their exact semantic schema, ProfileID,
manifest, relation, and layout. Unknown or mismatched identities fail closed.

Fixed-entropy tests protect proof and presentation identity across worker counts
and portable/native leaf implementations. Independent benchmark runs use fresh
entropy and are performance evidence, not equality evidence.

## Lattice-estimator scope

`tools/intgenisis_lattice_security_estimator.py` pins
`malb/lattice-estimator` commit
`3e48ef421ec256afddb3e7d2249a77eab6e9ba12`, estimator mode `rough`, Sage
10.9, and Python 3.12.13. It rejects a different origin, commit, or modified
tracked checkout.

The commitment model reports 131.113 bits for its best rough MLWE attack. Its
MSIS `inf` result is an estimator outcome, not unconditional binding. The
recorded commitment hiding and binding games remain explicit assumptions; the
cardinality diagnostics are not reductions.

The NTRU public-equation SIS/ISIS surrogate reports 240.900 bits for the
configured infinity-norm bound and 276.524 bits for the C-style Euclidean
bound. It does not analyze trapdoor leakage or establish complete-system
security. The `h_tran` calculation is explicitly a bounded-linear surrogate
and is not a model, proof, or security estimate for the live rational inverse
relation.

Reproduction requires a detached estimator checkout and the recorded
Sage/Python environment:

```sh
git clone https://github.com/malb/lattice-estimator.git ../lattice-estimator
git -C ../lattice-estimator checkout --detach \
  3e48ef421ec256afddb3e7d2249a77eab6e9ba12

PYTHONDONTWRITEBYTECODE=1 /path/to/sage-python \
  tools/intgenisis_lattice_security_estimator.py \
  --estimator-path ../lattice-estimator --pretty
```
