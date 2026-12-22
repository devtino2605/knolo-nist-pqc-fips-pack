---
name: fips-205-slh-dsa
description: Final NIST FIPS 205 (SLH-DSA) August 2024 stateless hash-based signature parameter sets, SHA2 vs SHAKE address compression, and SPHINCS+ incompatibilities.
---

# NIST FIPS 205 — Stateless Hash-Based Digital Signature Standard (SLH-DSA)

Final standard published August 13, 2024 by NIST. Supersedes SPHINCS+ Round 3.

## Final 12 Parameter Sets and Exact Byte Lengths

| Parameter Set Family (SHA2 & SHAKE) | Security Category | n (bytes) | Tree Height h | Hypertree Layers d | Public Key (pk) | Private Key (sk) | Signature |
| --- | --- | --- | --- | --- | --- | --- | --- |
| SLH-DSA-SHA2-128s / SLH-DSA-SHAKE-128s | Category 1 | 16 | 63 | 7 | 32 bytes | 64 bytes | 7,856 bytes |
| SLH-DSA-SHA2-128f / SLH-DSA-SHAKE-128f | Category 1 | 16 | 66 | 22 | 32 bytes | 64 bytes | 17,088 bytes |
| SLH-DSA-SHA2-192s / SLH-DSA-SHAKE-192s | Category 3 | 24 | 63 | 7 | 48 bytes | 96 bytes | 16,224 bytes |
| SLH-DSA-SHA2-192f / SLH-DSA-SHAKE-192f | Category 3 | 24 | 66 | 22 | 48 bytes | 96 bytes | 35,664 bytes |
| SLH-DSA-SHA2-256s / SLH-DSA-SHAKE-256s | Category 5 | 32 | 64 | 8 | 64 bytes | 128 bytes | 29,792 bytes |
| SLH-DSA-SHA2-256f / SLH-DSA-SHAKE-256f | Category 5 | 32 | 68 | 17 | 64 bytes | 128 bytes | 49,856 bytes |

## Breaking Changes Between SPHINCS+ Round 3 and Final FIPS 205

1. **Removed "robust" tweakable hash variants**: FIPS 205 standardizes ONLY the unmasked ("simple") SPHINCS+ instantiations; Haraka and "robust" bitmask variants are excluded.
2. **Unified `(0x00, |ctx|, ctx)` Pure and `(0x01, |ctx|, ctx, OID, PH(M))` HashSLH-DSA framing**: Matches FIPS 204 domain separation (`|ctx| <= 255` bytes; `|ctx| > 255` fails closed). Raw SPHINCS+ signatures lack this 2-byte prefix and do not verify under FIPS 205.
3. **22-byte compressed `ADRS^c` on SHA2 vs 32-byte `ADRS` on SHAKE**: SHA2 parameter sets compress the 32-byte hash tree address into 22 bytes (`layer: 1B, tree: 8B, type: 1B,remaining: 12B`) and split Category 1 (`SHA-256` everywhere) from Category 3/5 (`SHA-256` for `F` and `PRF`, `SHA-512` for `H`, `T_l`, and `H_msg`).
