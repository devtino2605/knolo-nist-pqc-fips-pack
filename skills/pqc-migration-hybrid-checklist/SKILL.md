---
name: pqc-migration-hybrid-checklist
description: Production TLS 1.3 X25519MLKEM768, CNSA 2.0 timeline, PKIX OIDs, and fail-closed verification rules for post-quantum cryptography rollouts.
---

# Post-Quantum Cryptography Production Engineering & Hybrid Migration Checklist

## 1. TLS 1.3 & Hybrid Key Exchange (`X25519MLKEM768`)
- **IETF Hybrid NamedGroup (`0x11EC`, `X25519MLKEM768`)**: Concatenates `ML-KEM-768` FIRST (`ek` 1,184 B + X25519 `pk` 32 B = **1,216-byte** `ClientHello` key share; `c` 1,088 B + X25519 `pk` 32 B = **1,120-byte** `ServerHello` key share; combined shared secret `ss = ML-KEM_K (32 B) || X25519_shared (32 B)` = **64 bytes**).
- **Reverse-order trap**: Legacy `X25519Kyber768Draft00` (`0x6399`) placed X25519 FIRST (`32 B || 1,184 B`) and used Kyber Round 3; `X25519MLKEM768` (`0x11EC`) places **ML-KEM-768 FIRST** (`1,184 B || 32 B`) and uses final FIPS 203.
- **TCP/MTU middlebox fragmentation**: Because a `1,216-byte` `ClientHello` key share pushes TLS `ClientHello` across a single 1,500-byte Ethernet MTU into 2 TCP segments, inspect middleboxes/firewalls that drop multi-segment `ClientHello` records without reassembly.

## 2. NSA CNSA 2.0 & NIST SP 800-227 Compliance Checkpoints
- **CNSA 2.0 target algorithms**: `ML-KEM-1024` for general key establishment, `ML-DSA-87` for firmware/software/certificate signatures, and LMS/XMSS (stateful) or `SLH-DSA` (stateless backup where stateful tracking is infeasible).
- **Key-reuse safety (`NIST SP 800-227`)**: When reusing static `ML-KEM` decapsulation keys across sessions, enforce implicit rejection (`J(z || c)` in constant time without timing side-channels on re-encryption comparison `c == c'`) and bind both `ek` and `c` into the protocol transcript hash.
- **Seed vs Expanded Key Storage**: Prefer storing the 64-byte `(d, z)` seed for `ML-KEM` and 32-byte `xi` seed for `ML-DSA` in KMS/HSM envelopes and expanding `(ek, dk)` / `(pk, sk)` deterministically on load rather than trusting unvalidated multi-kilobyte expanded private-key blobs.
