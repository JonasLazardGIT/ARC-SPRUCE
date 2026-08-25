# Third-Party Notices

This repository depends on third-party Go modules for the executable and on an
external Sage/Python environment for security-estimator reproduction. The
external estimator and Sage environment are not vendored or copied into the
Docker image.

## Direct Go dependencies

The complete module graph and checksums are in [go.mod](go.mod) and
[go.sum](go.sum). The direct dependencies are:

| Module | Pinned version | Upstream license |
| --- | --- | --- |
| `github.com/tuneinsight/lattigo/v4` | `v4.1.1` | Apache-2.0 |
| `golang.org/x/crypto` | `v0.54.0` | BSD-3-Clause |
| `golang.org/x/sys` | `v0.47.0` | BSD-3-Clause |

The audited license bundle for these direct dependencies is stored under
`third_party/licenses`. Binary redistributors must retain the notices and
license materials required by those licenses, including notices for applicable
transitive dependencies. The Docker image installs the repository license,
this notice, and the dependency bundle under `/licenses`.

## Optional ARM64 leaf-commit backend

Builds using the `spruce_arm64_native` tag vendor XKCP's four-way AArch64
Keccak-p[1600] permutation from commit
`eb5244d6b95fb1c434b211bac293093e18aa8fd1`. The source is licensed under
Apache-2.0 OR ISC OR MIT and retains its upstream copyright and SPDX notices.
The applicable license text and provenance are recorded in
`third_party/licenses/XKCP-ARMv8A-SHA3.txt`.

## External lattice estimator

Security-estimator reproduction uses
[`malb/lattice-estimator`](https://github.com/malb/lattice-estimator) at commit
`3e48ef421ec256afddb3e7d2249a77eab6e9ba12`. Upstream identifies the estimator
license as LGPL-3.0-or-later. The estimator script verifies the full commit and
rejects a checkout with tracked modifications before running.

The required runtime recorded for this artifact is Sage 10.9 on Python
3.12.13. Sage and its environment contain their own third-party components and
license notices; neither is redistributed here. See
[the security documentation](docs/SECURITY.md) for the exact reproduction
commands and model limitations.
