# NIST Post-Quantum Cryptography Engineering Readiness Pack (`FIPS 203 / 204 / 205`)

An open-license (**Apache-2.0**) Knolo V5 Knowledge Pack built with `@knolo/box`, served over `@knolo/mcp`, and verified end-to-end with `knolo receipt export --redact`, `knolo receipt verify`, and `knolo receipt cite` (`knolo-verified-answer-v1`).

## Why This Pack Exists

Model weights and older codebases frequently mix **Round-3 CRYSTALS-Kyber, CRYSTALS-Dilithium, and SPHINCS+** drafts with the **final August 13, 2024 NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA)** standards — causing silent wire incompatibilities and buffer truncations:

- **`skills/fips-203-ml-kem/SKILL.md`**: Exact `ML-KEM-512 / 768 / 1024` byte sizes, removed pre-hash `H(m)` in `ML-KEM.Encaps`, direct `G(m || H(ek))` shared-secret output, and mandatory Section 7.2 modulus checks (`< q = 3329`).
- **`skills/fips-204-ml-dsa/SKILL.md`**: Exact `ML-DSA-44 / 65 / 87` byte sizes (`3,309 B` on ML-DSA-65 vs `3,293 B` on Dilithium3; `4,627 B` on ML-DSA-87 vs `4,595 B` on Dilithium5 due to `c_tilde` scaling), mandatory `(0x00, |ctx|, ctx)` domain-separation prefix (`|ctx| <= 255`), 64-byte `tr`, and hedged signing.
- **`skills/fips-205-slh-dsa/SKILL.md`**: All 12 `SLH-DSA` SHA2/SHAKE parameter sets (`7,856 B` to `49,856 B`), removal of SPHINCS+ robust bitmasks, and 22-byte compressed `ADRS^c` on SHA2.
- **`skills/pqc-migration-hybrid-checklist/SKILL.md`**: TLS 1.3 `X25519MLKEM768` (`0x11EC`, ML-KEM-768 key share first vs draft `0x6399` X25519 first), TCP `ClientHello` fragmentation, CNSA 2.0 targets, and NIST SP 800-227 key-reuse rules.

## Pinned Knowledge Image (`verification/skills.v5`)

- **License**: `Apache-2.0` (`LICENSE`, `NOTICE.md`)
- **`sha256`**: `0e5989d1e85d708f57b2ad22c0dd7b964be4c302b60ab2a6761cd27ba45ffa48`
- **`stateRoot`**: `sha256-4f12da10766a1bcf905e7900feb61db40cf8d70671da51251fa2b22c2f551d9e`

## Mount with `@knolo/mcp`

```json
{
  "agentId": "pqc-readiness-audit",
  "auditDir": "./audit",
  "mounts": [
    {
      "id": "skills",
      "path": "./verification/skills.v5",
      "sha256": "0e5989d1e85d708f57b2ad22c0dd7b964be4c302b60ab2a6761cd27ba45ffa48",
      "stateRoot": "sha256-4f12da10766a1bcf905e7900feb61db40cf8d70671da51251fa2b22c2f551d9e",
      "policyPath": "./verification/policy.json",
      "agents": ["pqc-readiness-audit"],
      "principal": "box:reader"
    }
  ]
}
```

## Verified Query Receipt (`knolo receipt verify` & `knolo receipt cite`)

Sample query executed over `@knolo/mcp` (`knolo_search`) and exported with `--redact` (`verification/sample-receipt.bundle.json`). Note: `--redact` omits the caller metadata while retaining the query text for replay verification — do not share a receipt bundle if the question itself is confidential.

### `knolo receipt verify verification/sample-receipt.bundle.json --pack verification/skills.v5`

```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_9eaad23de4244bc58ca9ac61",
  "byteSha256": "0e5989d1e85d708f57b2ad22c0dd7b964be4c302b60ab2a6761cd27ba45ffa48",
  "stateRoot": "sha256-4f12da10766a1bcf905e7900feb61db40cf8d70671da51251fa2b22c2f551d9e",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

### `knolo receipt cite verification/sample-receipt.bundle.json --pack verification/skills.v5`

```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-682e1c6a181c482c1bd64570d577e132fa910e7615a6ee5b22ca3dc07318dc05",
  "pack": {
    "byteSha256": "0e5989d1e85d708f57b2ad22c0dd7b964be4c302b60ab2a6761cd27ba45ffa48",
    "stateRoot": "sha256-4f12da10766a1bcf905e7900feb61db40cf8d70671da51251fa2b22c2f551d9e"
  }
}
```

*Reminder: A `knolo-verified-answer-v1` object verifies the receipt bundle and pinned Knowledge Image (`byteSha256` + `stateRoot`), not the prose sentence written above it.*

## Reproduce & Tamper-Check Locally

```bash
npm install
npm run verify
```

(Or against a local `knolo-core` checkout: `KNOLO_CORE_ROOT=/path/to/knolo-core node verify.mjs`.)
