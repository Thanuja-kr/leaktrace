# LeakTrace Threat Model

## 1. Scope and Adversary Context

LeakTrace targets offline and intermittently connected document dissemination workflows inspired by SIH26237. Because Phase 1 only initializes the backend skeleton and documentation, this threat model establishes the security assumptions, attacker capabilities, and defensive boundaries guiding all subsequent phases.

### MVP Baseline Assumptions

- **Software-Managed Keys:** Private keys for the Distribution Authority, Recipient Clients, and Ledger Nodes are managed in software on standard Windows 11 endpoints (not inside HSMs, smartcards, or hardware TEEs).
- **Synthetic Data Only:** MVP deployments operate exclusively on synthetic test documents.
- **Non-Guilt Attribution:** Forensic extraction attributes a leaked sample to an associated copy and decryption session, never proving personal intent or individual guilt on its own.

---

## 2. Assets to Protect

| Asset | Security Property | Owner / Location |
|---|---|---|
| Source Master Document | Confidentiality, Integrity | Distribution Authority |
| Distributed Encrypted Package | Confidentiality (PQ-resistant), Authenticity | Transit / Recipient Client |
| Private Decryption & Signing Keys | Confidentiality, Access Control | DA / RC / LN (software-managed in MVP) |
| Forensic Watermark & Session Payload | Robustness, Integrity, Unforgeability | Embedded in decrypted output |
| Audit Ledger Commitments | Append-Only Integrity, Non-Equivocation | Ledger Nodes (SQLite) |
| Attribution Evidence Bundle | Verifiability, Chain Integrity | Forensic Analyzer -> Standalone Verifier |

---

## 3. Trust Boundaries

1. **Distribution Authority Boundary:** Trusted to generate authentic packages and honest issuance commitments; compromise of DA signing keys allows fraudulent package issuance.
2. **Recipient Client Boundary:** Semi-trusted/adversarial post-decryption model. The recipient is authorized to decrypt the document, yet may leak the decrypted artifact. However, if the client OS itself is rooted prior to decryption, an attacker could intercept plaintext before watermarking completes.
3. **Ledger Node Boundary:** Ledger Nodes are untrusted for plaintext confidentiality (they never receive plaintext) and partially trusted for availability; tamper-evident chaining and multi-node verification detect unauthorized history rewriting.
4. **Standalone Verifier Boundary:** Minimal trust assumption — relies strictly on cryptographic signature verification and public commitments.

---

## 4. Threat Scenarios and Mitigations

### T1: Passive Interception / Harvest-Now-Decrypt-Later (HNDL)
- **Threat:** Adversary captures encrypted distribution packages in transit (e.g., compromised USB transfer or offline relay) intending to break classical public-key encryption once quantum computing matures.
- **Planned Mitigation:** Hybrid/post-quantum key encapsulation and authenticated symmetric encryption inside `src/crypto/`.

### T2: Authorized Insider Plaintext Leakage
- **Threat:** An authorized recipient decrypts the document and leaks it externally via file export, format conversion, printing/scanning, screen capture, cropping, JPEG compression, or metadata stripping.
- **Planned Mitigation:** Decryption-time multi-layer forensic watermarking paired with error-correcting codes (`src/fingerprint/` + `src/watermark/`), decoupling attribution from fragile file metadata alone.

### T3: Collusion Attacks Across Recipients
- **Threat:** Two or more recipients compare or average differently watermarked copies of the same document to locate and erase identifying differences.
- **Planned Mitigation:** Structured fingerprint codewords / collusion-resistant payload design evaluated under `attacks/` and `experiments/`.

### T4: Audit Log Tampering or Attribution Framing
- **Threat:** An insider alters local SQLite audit records to erase a decryption event or frame another copy/session identifier.
- **Planned Mitigation:** Cryptographic hash-chaining across Ledger Nodes, signed checkpoints, asymmetric signatures on issuance/session commitments, and independent checks by the Standalone Verifier.

### T5: Endpoint Key Theft or Shared Credential Misuse
- **Threat:** Malware or another local user steals a recipient's software-managed key or uses an unlocked session to decrypt a document.
- **Residual Risk (MVP):** Because MVP keys are software-managed without hardware backing, endpoint compromise can enable unauthorized decryption under a legitimate identity. **Consequently, attribution identifies only the associated copy and session — not personal guilt.**

---

## 5. Explicit Non-Goals (Out of Scope for Offline Software MVP)

- Preventing all analog-hole leaks (e.g., photographing a monitor with an external camera when no physical controls exist) — LeakTrace aims for *post-incident attribution*, not impossible physical DRM.
- Defending against kernel-level malware or rootkits capturing unwatermarked buffers in memory on a compromised client OS.
- Real-time instantaneous key revocation across completely air-gapped nodes with zero synchronization path.
