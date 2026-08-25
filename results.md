# ARC-SPRUCE Section 6 accepted measurements

These results support Section 6, "Concrete Parameters and Implementation," of the anonymous paper *ARC-SPRUCE: Post-Quantum Blind Signatures and Anonymous Rate-Limiting Credentials*.

> Accepted native Apple ARM64 measurements. The Docker and `make portable` builds use the portable backend and do not reproduce these M5 Pro timings.

- Source commit: `a9f8754c382130e8a1c14a6035c291121d7ff671`
- Source digest: `6af571a6e2015fcff7b057612090fd835f23e31858f43c126855a85f041028cd`
- Build digest: `7aa3ec279dfc5b7443f66df4f70b5f8e768c9d6a2428268063bf035b3282d339`
- Campaign: `publication-native-leaf-m5-pro-a9f8754`; manifest `8bae902c9b24a33ce236c54f0af4a9a76c5d0c2177ace38529c695a7be695b14`
- Machine: Apple M5 Pro; darwin/arm64 · 15 CPUs · GOMAXPROCS=15
- Runtime: go1.26.5; backend `sha3=arm64-sha3;formal=arm64-neon-u32x4;decs-leaf=arm64-neon+xkcp-shake256x4`; 15 workers
- Runs: 7 fresh-process, cold-start lifecycles per profile (119 total); no warm-ups

Medians are shown with median absolute deviation (MAD). Issuance construction is the issuance proof-building call. Showing preparation is `proof_prepare`; showing construction is `proof_core`. Setup, key generation, signing, encoding, decoding, and verification are not included in the construction columns.

| Profile | Issuance construction | Issuance verification | Showing preparation | Showing construction | Showing verification | Issuance proof | Showing proof | Presentation |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `bq96-32-size` | 241.3 ± 2.6 ms | 128.8 ± 1.4 ms | 141.8 ± 0.5 ms | 751.3 ± 1.9 ms | 90.8 ± 0.2 ms | 16.737 ± 0.021 KB | 33.699 ± 0.042 KB | 33.732 ± 0.042 KB |
| `bq96-32-balanced` | 69.0 ± 0.9 ms | 129.0 ± 0.5 ms | 114.6 ± 1.2 ms | 342.9 ± 1.6 ms | 90.6 ± 0.3 ms | 17.190 ± 0.042 KB | 34.863 ± 0.063 KB | 34.896 ± 0.063 KB |
| `bq96-32-speed` | 45.3 ± 0.4 ms | 129.5 ± 1.0 ms | 110.5 ± 0.8 ms | 176.2 ± 0.9 ms | 89.3 ± 0.4 ms | 18.310 ± 0.022 KB | 36.345 ± 0.063 KB | 36.378 ± 0.063 KB |
| `bq96-32-high-grinding` | 217.7 ± 8.6 ms | 112.4 ± 0.1 ms | 122.9 ± 1.8 ms | 584.3 ± 14.7 ms | 87.3 ± 0.1 ms | 15.219 ± 0.021 KB | 30.990 ± 0.062 KB | 31.023 ± 0.062 KB |
| `bq96-96-size` | 232.3 ± 0.9 ms | 183.1 ± 0.4 ms | 132.6 ± 1.5 ms | 756.5 ± 4.1 ms | 102.7 ± 0.2 ms | 28.542 ± 0.111 KB | 53.757 ± 0.037 KB | 53.790 ± 0.037 KB |
| `bq96-96-balanced` | 101.1 ± 0.9 ms | 183.5 ± 0.8 ms | 113.6 ± 0.9 ms | 345.2 ± 1.1 ms | 104.6 ± 1.1 ms | 29.391 ± 0.112 KB | 55.408 ± 0.074 KB | 55.441 ± 0.074 KB |
| `bq96-96-speed` | 62.8 ± 0.6 ms | 183.1 ± 0.4 ms | 110.2 ± 0.7 ms | 206.9 ± 2.0 ms | 106.7 ± 0.8 ms | 31.253 ± 0.038 KB | 59.172 ± 0.037 KB | 59.205 ± 0.037 KB |
| `wf128-size` | 249.8 ± 0.3 ms | 130.5 ± 0.1 ms | 143.1 ± 0.1 ms | 774.8 ± 1.2 ms | 90.3 ± 0.4 ms | 18.072 ± 0.064 KB | 35.269 ± 0.032 KB | 35.310 ± 0.032 KB |
| `wf128-balanced` | 70.1 ± 0.9 ms | 129.0 ± 0.2 ms | 113.9 ± 0.5 ms | 349.8 ± 0.6 ms | 90.8 ± 0.2 ms | 18.643 ± 0.064 KB | 36.285 ± 0.033 KB | 36.326 ± 0.033 KB |
| `wf128-speed` | 45.0 ± 0.4 ms | 129.7 ± 0.4 ms | 110.9 ± 0.7 ms | 173.2 ± 0.7 ms | 92.2 ± 0.5 ms | 19.699 ± 0.192 KB | 38.563 ± 0.095 KB | 38.604 ± 0.095 KB |
| `wf128-high-grinding` | 221.5 ± 6.2 ms | 112.3 ± 0.1 ms | 123.1 ± 0.6 ms | 601.8 ± 8.9 ms | 87.7 ± 0.1 ms | 16.594 ± 0.032 KB | 32.398 ± 0.032 KB | 32.439 ± 0.032 KB |
| `bq128-64-size` | 235.3 ± 1.2 ms | 182.3 ± 1.1 ms | 132.0 ± 0.8 ms | 766.1 ± 2.9 ms | 103.5 ± 0.4 ms | 27.857 ± 0.164 KB | 52.895 ± 0.132 KB | 52.936 ± 0.132 KB |
| `bq128-64-balanced` | 100.4 ± 0.6 ms | 183.0 ± 0.2 ms | 113.2 ± 1.4 ms | 345.4 ± 1.0 ms | 104.5 ± 0.4 ms | 28.676 ± 0.066 KB | 54.588 ± 0.100 KB | 54.629 ± 0.100 KB |
| `bq128-64-speed` | 65.1 ± 0.6 ms | 184.3 ± 0.9 ms | 110.3 ± 0.5 ms | 217.6 ± 1.3 ms | 106.4 ± 0.2 ms | 30.038 ± 0.198 KB | 57.770 ± 0.133 KB | 57.811 ± 0.133 KB |
| `bq128-128-size` | 383.1 ± 2.5 ms | 242.4 ± 0.8 ms | 126.0 ± 1.1 ms | 803.9 ± 4.5 ms | 124.3 ± 0.5 ms | 41.863 ± 0.147 KB | 75.568 ± 0.147 KB | 75.609 ± 0.147 KB |
| `bq128-128-balanced` | 179.2 ± 0.4 ms | 239.5 ± 1.2 ms | 114.5 ± 1.6 ms | 453.6 ± 2.4 ms | 126.6 ± 1.0 ms | 43.141 ± 0.293 KB | 77.688 ± 0.147 KB | 77.729 ± 0.147 KB |
| `bq128-128-speed` | 93.1 ± 0.4 ms | 240.2 ± 0.9 ms | 109.6 ± 0.7 ms | 265.7 ± 1.8 ms | 126.6 ± 0.4 ms | 45.811 ± 0.294 KB | 82.994 ± 0.048 KB | 83.035 ± 0.048 KB |

Supporting lifecycle averages across all 119 runs:

- Issuer NTRU key generation: 1214.5 ms
- Message signing call: 281.5 ms

The two high-grinding profiles are experimental variable-time operating points; the reported median and MAD do not provide a deployment tail bound. The fixed campaign does not measure asymptotic scaling. All measurements retain the CROM, proof-only claim boundary.
