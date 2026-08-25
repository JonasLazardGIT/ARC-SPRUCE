# ARC-SPRUCE Section 6 accepted measurements

These results support Section 6, "Concrete Parameters and Implementation," of the anonymous paper *ARC-SPRUCE: Post-Quantum Blind Signatures and Anonymous Rate-Limiting Credentials*.

> Accepted native Apple ARM64 measurements. The Docker and `make portable` builds use the portable backend and do not reproduce these M5 Pro timings.

- Source commit: `2dc8b76cad1468ea5f8f2c5fcd4e92f070aff97d`
- Source digest: `bfedc126c61c93bf806562d61c723bf38c61dd1891791c7341ec2c90b7229dab`
- Build digest: `2342f694fbdb692477d32adea9ded191b362c0463375585f4514a54b40cecadb`
- Campaign: `publication-native-leaf-m5-pro-2dc8b76`; manifest `d721550deda3a0ffa1e6fdfcdb375b3f58279d1dac3031d858a2559a54ab3a91`
- Machine: Apple M5 Pro; darwin/arm64 · 15 CPUs · GOMAXPROCS=15
- Runtime: go1.26.5; backend `sha3=arm64-sha3;formal=arm64-neon-u32x4;decs-leaf=arm64-neon+xkcp-shake256x4`; 15 workers
- Runs: 7 fresh-process, cold-start lifecycles per profile (119 total); no warm-ups

Medians are shown with median absolute deviation (MAD). Issuance construction is the issuance proof-building call. Showing preparation is `proof_prepare`; showing construction is `proof_core`. The showing proof-verification core is separated from the complete external-verifier total. Setup, key generation, signing, encoding, and decoding are not included in proof-core columns.

| Profile | Issuance construction | Issuance verification core | Showing preparation | Showing construction | Showing verification core | Showing verifier total | Issuance proof | Showing proof | Presentation |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `bq96-32-size` | 240.5 ± 1.4 ms | 22.2 ± 0.9 ms | 141.7 ± 1.6 ms | 746.5 ± 1.5 ms | 28.6 ± 0.3 ms | 89.5 ± 0.8 ms | 16.758 ± 0.043 KB | 33.783 ± 0.063 KB | 33.816 ± 0.063 KB |
| `bq96-32-balanced` | 68.8 ± 1.0 ms | 22.0 ± 0.3 ms | 114.3 ± 1.0 ms | 343.7 ± 0.9 ms | 29.1 ± 0.1 ms | 90.5 ± 0.3 ms | 17.169 ± 0.042 KB | 34.843 ± 0.062 KB | 34.876 ± 0.062 KB |
| `bq96-32-speed` | 44.8 ± 0.3 ms | 22.4 ± 0.4 ms | 113.3 ± 2.4 ms | 177.0 ± 0.9 ms | 28.5 ± 0.3 ms | 89.4 ± 0.3 ms | 18.269 ± 0.063 KB | 36.387 ± 0.021 KB | 36.420 ± 0.021 KB |
| `bq96-32-high-grinding` | 208.0 ± 8.1 ms | 21.3 ± 0.4 ms | 124.5 ± 1.1 ms | 596.9 ± 13.8 ms | 26.2 ± 0.1 ms | 86.5 ± 0.5 ms | 15.303 ± 0.041 KB | 31.074 ± 0.062 KB | 31.107 ± 0.062 KB |
| `bq96-96-size` | 236.9 ± 1.5 ms | 29.5 ± 0.5 ms | 132.1 ± 0.6 ms | 785.3 ± 3.1 ms | 38.4 ± 0.1 ms | 102.8 ± 0.5 ms | 28.727 ± 0.037 KB | 53.647 ± 0.075 KB | 53.680 ± 0.075 KB |
| `bq96-96-balanced` | 103.8 ± 1.5 ms | 30.1 ± 0.6 ms | 113.4 ± 0.6 ms | 351.8 ± 1.8 ms | 39.5 ± 0.2 ms | 104.4 ± 0.5 ms | 29.502 ± 0.074 KB | 55.519 ± 0.037 KB | 55.552 ± 0.037 KB |
| `bq96-96-speed` | 62.6 ± 1.7 ms | 31.1 ± 0.5 ms | 111.2 ± 0.6 ms | 210.8 ± 2.1 ms | 40.6 ± 0.3 ms | 105.4 ± 0.4 ms | 31.254 ± 0.073 KB | 59.210 ± 0.221 KB | 59.243 ± 0.221 KB |
| `wf128-size` | 261.2 ± 2.9 ms | 23.3 ± 0.8 ms | 144.2 ± 1.3 ms | 803.3 ± 4.2 ms | 28.8 ± 0.2 ms | 90.1 ± 1.0 ms | 18.136 ± 0.032 KB | 35.109 ± 0.097 KB | 35.150 ± 0.097 KB |
| `wf128-balanced` | 69.8 ± 0.3 ms | 22.0 ± 0.2 ms | 115.4 ± 1.5 ms | 357.8 ± 0.4 ms | 29.5 ± 0.1 ms | 91.7 ± 0.7 ms | 18.418 ± 0.192 KB | 36.348 ± 0.032 KB | 36.389 ± 0.032 KB |
| `wf128-speed` | 44.8 ± 0.4 ms | 22.9 ± 0.6 ms | 112.0 ± 0.8 ms | 176.2 ± 1.2 ms | 30.0 ± 0.2 ms | 91.4 ± 0.7 ms | 19.731 ± 0.032 KB | 38.530 ± 0.160 KB | 38.571 ± 0.160 KB |
| `wf128-high-grinding` | 209.6 ± 8.6 ms | 20.5 ± 0.9 ms | 125.1 ± 0.8 ms | 600.8 ± 15.1 ms | 26.3 ± 0.2 ms | 86.5 ± 0.6 ms | 16.561 ± 0.129 KB | 32.430 ± 0.096 KB | 32.471 ± 0.096 KB |
| `bq128-64-size` | 238.4 ± 1.1 ms | 29.6 ± 0.2 ms | 133.2 ± 1.1 ms | 788.6 ± 5.4 ms | 38.0 ± 0.3 ms | 101.9 ± 0.3 ms | 27.889 ± 0.132 KB | 52.961 ± 0.033 KB | 53.002 ± 0.033 KB |
| `bq128-64-balanced` | 103.6 ± 1.5 ms | 30.3 ± 0.5 ms | 113.2 ± 1.0 ms | 354.0 ± 3.9 ms | 39.2 ± 0.1 ms | 104.3 ± 1.2 ms | 28.676 ± 0.132 KB | 54.621 ± 0.034 KB | 54.662 ± 0.034 KB |
| `bq128-64-speed` | 65.7 ± 0.9 ms | 30.4 ± 0.1 ms | 110.3 ± 1.2 ms | 221.8 ± 0.7 ms | 41.4 ± 0.5 ms | 106.7 ± 0.3 ms | 29.972 ± 0.099 KB | 57.835 ± 0.132 KB | 57.876 ± 0.132 KB |
| `bq128-128-size` | 396.7 ± 3.0 ms | 40.4 ± 0.1 ms | 127.0 ± 0.5 ms | 831.3 ± 3.0 ms | 54.2 ± 0.7 ms | 122.9 ± 1.2 ms | 42.108 ± 0.098 KB | 75.421 ± 0.050 KB | 75.462 ± 0.050 KB |
| `bq128-128-balanced` | 185.4 ± 0.7 ms | 40.7 ± 0.4 ms | 114.6 ± 1.5 ms | 467.1 ± 1.7 ms | 56.3 ± 0.2 ms | 125.4 ± 0.7 ms | 43.288 ± 0.244 KB | 77.786 ± 0.147 KB | 77.827 ± 0.147 KB |
| `bq128-128-speed` | 93.8 ± 0.6 ms | 39.9 ± 0.4 ms | 111.2 ± 0.4 ms | 269.8 ± 0.8 ms | 55.9 ± 0.5 ms | 124.3 ± 1.3 ms | 45.713 ± 0.196 KB | 82.847 ± 0.342 KB | 82.888 ± 0.342 KB |

Supporting lifecycle averages across all 119 runs:

- Issuer NTRU key generation: 1218.4 ms
- Message signing call: 281.0 ms

The two high-grinding profiles are experimental variable-time operating points; the reported median and MAD do not provide a deployment tail bound. The fixed campaign does not measure asymptotic scaling. All measurements retain the CROM, proof-only claim boundary.
