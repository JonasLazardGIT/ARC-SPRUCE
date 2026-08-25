# ARC-SPRUCE research artifact

This is the anonymous SPRUCE artifact for the paper **“ARC-SPRUCE:
Post-Quantum Blind Signatures and Anonymous Rate-Limiting Credentials.”** It
implements the paper’s compiled hidden-nonce statement, exposes exactly the
seventeen reviewed profiles, and validates the accepted measurements. It is a
focused research artifact, not a general-purpose cryptographic library.

## Paper-to-command map

| Paper section | Artifact entry point | What it demonstrates |
| --- | --- | --- |
| Section 3, “Blind Signatures” | `spruce issue …` | Staged setup, commitment, pre-sign proof, signing, and finalization |
| Section 4, “From Blind Signatures to ARCs” | `spruce show create/verify` | Rate-limited presentation and replay-aware verification |
| Section 5, “Encoding Relations for SmallWood” | `issue prove`, `show create/verify`, `profiles run` | Compiled issuance and showing proof relations |
| Section 6, “Concrete Parameters and Implementation” | `profiles list/benchmark`, `results validate` | Retained profiles, live measurements, and accepted results |

The executable implements the Section 5 compiled statement: the holder nonce
is hidden and the derived tag is public. It does not claim byte-for-byte
identity with the more abstract public-nonce relation in Section 4.

## Quick start

Build the portable binary and inspect the five security targets and their
`size`, `balanced`, `speed`, and optional `high-grinding` choices:

```sh
make portable
./bin/spruce --version
./bin/spruce profiles list
```

Run one verified issuance-and-showing lifecycle:

```sh
./bin/spruce profiles run \
  --profile wf128-speed \
  --workspace ./workspace \
  --format text
```

The workspace contains private keys and mutable nonce/replay state. Do not
commit it. Use a new workspace for each one-shot lifecycle.

Run a small fresh-process benchmark:

```sh
./bin/spruce profiles benchmark \
  --profile wf128-speed \
  --workspace ./bench \
  --runs 3 \
  --format text
```

Use `--format json` for one strict JSON document. JSON retains every exact
timing sample, byte count, verification result, backend identity, worker
count, and native-batch/scalar-tail/fallback counter. Text has no color and
uses decimal KB. Live timings are smoke measurements; they are not the
accepted M5 Pro campaign.

The two `high-grinding` profiles are experimental variable-time operating
points. Their runtime has a long tail and no hard bound.

## Portable and native builds

`make portable` creates `bin/spruce` with Cgo disabled, scalar formal
evaluation, and scalar DECS leaves. It has no Apple, architecture-specific
assembly, emulation, or external-library dependency. Standard Go SHA-3 may
still use the runtime acceleration available on the host.

`make native` creates `bin/spruce-native`. It requires macOS ARM64 and Cgo and
fails on unsupported systems. The native version must report:

- SHA-3: `arm64-sha3`
- Formal evaluation: `arm64-neon-u32x4`
- DECS leaves: `arm64-neon+xkcp-shake256x4`

This is the accelerated path used by the accepted Apple M5 Pro campaign.
Scalar tail leaves are part of the four-way algorithm and remain distinct
from a full scalar fallback.

## Staged paper flow

The one-shot lifecycle composes the same file-based operations exposed below:

```sh
profile=wf128-speed
workspace=./manual-workspace

./bin/spruce issue setup-public --profile "$profile" --workspace "$workspace"
./bin/spruce issue setup-keys   --profile "$profile" --workspace "$workspace"
./bin/spruce issue commit       --profile "$profile" --workspace "$workspace"
./bin/spruce issue prove        --profile "$profile" --workspace "$workspace"
./bin/spruce issue sign         --profile "$profile" --workspace "$workspace"
./bin/spruce issue finalize     --profile "$profile" --workspace "$workspace"
./bin/spruce show create        --profile "$profile" --workspace "$workspace" --nonce 0
./bin/spruce show verify        --profile "$profile" --workspace "$workspace"
```

These commands preserve the canonical artifact encodings and durable
nonce-consumption/replay behavior.

## Accepted Section 6 results

Validate the checked-in accepted aggregates and timing-boundary supplement:

```sh
./bin/spruce results validate --repository .
```

The included anonymous-review evidence rehashes the byte-identical campaign
manifest and 17 measurement reports, then rederives the detailed construction
and proof-verification timing split from all 119 path-relativized lifecycle
derivatives. Complete external-verifier timings remain separately labelled:

```sh
./bin/spruce results validate \
  --repository . \
  --evidence ./evidence/native-m5-pro
```

`evidence/native-m5-pro/path-relativization-manifest.json` lists the exact 17
transformed JSON fields and maps every original lifecycle-report SHA-256 to its
published derivative SHA-256. After deanonymization, the same command accepts
the byte-identical original campaign for original-hash verification.

`make results` regenerates [results.md](results.md) exactly. It never replaces
the accepted evidence with cleanup or smoke-test measurements.

## Docker

Docker always uses the portable backend. It cannot reproduce, and must not be
used to support, the native M5 Pro latency claims.

```sh
make docker
docker run --rm spruce:portable profiles list

docker volume create spruce-workspace
docker run --rm \
  -v spruce-workspace:/workspace \
  spruce:portable profiles run \
  --profile wf128-speed --workspace /workspace/run --format text
```

For a host-visible workspace, pass the host’s numeric identity:

```sh
mkdir -p workspace
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/workspace:/workspace" \
  spruce:portable profiles run \
  --profile wf128-speed --workspace /workspace/run --format json
```

The multi-stage image pins Go 1.26.5, builds with `CGO_ENABLED=0`, runs as a
non-root user, and supports Linux AMD64 and ARM64.

## Validate the source

```sh
make check
CGO_ENABLED=1 go test -tags spruce_arm64_native ./...   # macOS ARM64 only
```

Further reading:

- [Protocol and paper alignment](docs/PAPER.md)
- [Security and claim boundary](docs/SECURITY.md)
- [Accepted results and reproduction](docs/RESULTS.md)
- [Accepted Section 6 table](results.md)
- [Third-party notices](THIRD_PARTY_NOTICES.md)
