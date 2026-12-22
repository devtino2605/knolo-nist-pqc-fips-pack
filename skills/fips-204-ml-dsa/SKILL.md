---
name: fips-204-ml-dsa
description: Final NIST FIPS 204 (ML-DSA) August 2024 parameter sets, signature byte-length growth over Dilithium, hedged signing, and mandatory context-string domain separation.
---

# NIST FIPS 204 — Module-Lattice-Based Digital Signature Standard (ML-DSA)

Final standard published August 13, 2024 by NIST. Supersedes CRYSTALS-Dilithium Round 3 and FIPS 204 IPD.

## Final Parameter Sets and Exact Byte Lengths

| Parameter Set | Security Category | Matrix (k, l) | eta | gamma1 | gamma2 | Public Key (pk) | Private Key (sk) | Signature | Commitment Hash c_tilde |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ML-DSA-44 | Category 2 | (4, 3) | 2 | 2^17 | (q-1)/88 | 1,312 bytes | 2,560 bytes | 2,420 bytes | 32 bytes |
| ML-DSA-65 | Category 3 | (6, 5) | 4 | 2^19 | (q-1)/32 | 1,952 bytes | 4,032 bytes | 3,309 bytes | 48 bytes |
| ML-DSA-87 | Category 5 | (8, 7) | 2 | 2^19 | (q-1)/32 | 2,592 bytes | 4,896 bytes | 4,627 bytes | 64 bytes |

*(Modulus `q = 8,380,417`, ring `Z_q[X]/(X^256 + 1)`, private seed `xi` = 32 bytes).*

## Breaking Changes Between CRYSTALS-Dilithium Round 3 and Final FIPS 204

1. **Larger signature byte lengths on ML-DSA-65 and ML-DSA-87**: Dilithium3 signatures were `3,293 bytes` and Dilithium5 signatures were `4,595 bytes` because Round 3 fixed `c_tilde` at 32 bytes across all levels. Final FIPS 204 scales `c_tilde` to `2 * lambda` bits (`32 / 48 / 64 bytes`), growing ML-DSA-65 signatures by +16 bytes to **3,309 bytes** and ML-DSA-87 signatures by +32 bytes to **4,627 bytes**. Fixed-size Dilithium buffers truncate valid FIPS 204 signatures.
2. **Mandatory Pure vs HashML-DSA domain-separation prefix**:
   - Pure `ML-DSA.Sign(sk, M, ctx)` constructs `M' = IntegerToBytes(0, 1) || IntegerToBytes(|ctx|, 1) || ctx || M`.
   - Pre-hash `HashML-DSA.Sign(sk, M, ctx, PH)` constructs `M' = IntegerToBytes(1, 1) || IntegerToBytes(|ctx|, 1) || ctx || OID || PH(M)`.
   - Context string `ctx` defaults to empty (`|ctx| = 0`) and MUST fail closed if `|ctx| > 255` bytes. Raw Dilithium lacked `(0x00, |ctx|)` framing.
3. **64-byte public-key transcript digest `tr`**: Dilithium Round 3 computed `tr = SHAKE256(pk, 32)` (32 bytes, FIPS 204 IPD also used 64 bytes). Final FIPS 204 fixes `tr = H(pk, 64)` (64 bytes).
4. **Hedged randomized signing by default**: Final `ML-DSA.Sign` samples 32 bytes of fresh randomness `rnd <- {0,1}^256` (`rnd = 0^256` only when deterministic mode is explicitly selected) to mitigate side-channel and fault attacks.
