---
name: fips-203-ml-kem
description: Final NIST FIPS 203 (ML-KEM) August 2024 parameter sets, byte sizes, encapsulation modulus check, and CRYSTALS-Kyber Round-3 wire incompatibilities.
---

# NIST FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)

Final standard published August 13, 2024 by NIST. Supersedes CRYSTALS-Kyber Round 3 and FIPS 203 Initial Public Draft (IPD).

## Final Parameter Sets and Exact Byte Lengths

| Parameter Set | Security Category | Matrix k | (eta1, eta2) | (du, dv) | Encapsulation Key (ek) | Decapsulation Key (dk) | Ciphertext (c) | Shared Secret (K) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ML-KEM-512 | Category 1 (AES-128) | 2 | (3, 2) | (10, 4) | 800 bytes | 1,632 bytes | 768 bytes | 32 bytes |
| ML-KEM-768 | Category 3 (AES-192) | 3 | (2, 2) | (10, 4) | 1,184 bytes | 2,400 bytes | 1,088 bytes | 32 bytes |
| ML-KEM-1024 | Category 5 (AES-256) | 4 | (2, 2) | (11, 5) | 1,568 bytes | 3,168 bytes | 1,568 bytes | 32 bytes |

## Breaking Changes Between CRYSTALS-Kyber Round 3 and Final FIPS 203

1. **Removed random-seed pre-hashing in encapsulation**: Kyber Round 3 hashed the 32-byte randomness `m <- H(m)` inside `Encaps`. Final FIPS 203 passes validated CSPRNG `m` directly into `(K, r) <- G(m || H(ek))`. Mixing Kyber768 and ML-KEM-768 produces non-matching shared secrets even with identical key material.
2. **Direct shared-secret derivation without outer ciphertext re-hash**: Kyber Round 3 derived `(K_bar, r) <- G(m || H(pk))` and computed `K <- KDF(K_bar || H(c))`. Final FIPS 203 returns `K` directly from `G(m || H(ek))` on valid decapsulation, and `K_bar <- J(z || c)` (`SHAKE256(z || c, 32)`) on implicit rejection.
3. **Mandatory encapsulation-key modulus check (FIPS 203 Section 7.2)**: Before calling `ML-KEM.Encaps_internal`, callers MUST verify `ek` length (`384k + 32` bytes) AND confirm `ByteEncode_12(ByteDecode_12(ek[0 : 384k])) == ek[0 : 384k]` so every polynomial coefficient is strictly `< q = 3329`.
4. **Decapsulation-key hash check (FIPS 203 Section 7.3)**: Callers validating untrusted `dk` blobs MUST verify `H(dk[384k : 768k + 32]) == dk[768k + 32 : 768k + 64]`.
