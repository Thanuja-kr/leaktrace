# LeakTrace System Limitations

This document records the explicit technical, operational, and evidentiary boundaries of LeakTrace, particularly in its MVP form.

---

## 1. MVP Key Management and Synthetic Data Boundary

- **Software-Managed Keys Only:** The LeakTrace MVP stores and uses cryptographic keys strictly in software (local filesystem/memory). It does **not** integrate Hardware Security Modules (HSMs), FIPS 140-3 hardware boundaries, smartcards, or TPM/TEE key sealing. Any local process or privileged user with read access to key material on the host poses a key-exposure risk.
- **Synthetic Documents Only:** All MVP workflows, test suites, watermarking experiments, and attack simulations operate exclusively on **synthetic documents**. The MVP must **not** be used to protect or process real classified, defense, medical, financial, or personally identifiable production records.

---

## 2. Evidentiary Meaning of Forensic Attribution

- **Copy and Session Identification — Not Proof of Personal Guilt:** When the Forensic Analyzer recovers a fingerprint/watermark and correlates it against Ledger Node commitments, the output establishes only that the analyzed sample is technically associated with a specific **issued document copy and decryption session**.
- **Factors Outside System Visibility:** LeakTrace cannot independently determine whether a decryption session was initiated by the named recipient personally, via stolen software keys/credentials, through remote endpoint compromise, or via physical access to an unattended unlocked terminal.
- **Required Corroboration:** Any organizational, administrative, or legal action requires independent corroboration (device forensics, physical access logs, chain-of-custody verification, and contextual investigation).

---

## 3. Offline Environment & Endpoint Constraints

- **Analog Hole & Pre-Watermark Memory Capture:** An offline software client cannot prevent external camera photography or privileged kernel-level screen/memory capture prior to or outside controlled rendering. LeakTrace is a forensic deterrence and attribution system, not absolute physical copy prevention.
- **Delayed Synchronization in Air-Gapped Deployments:** In fully disconnected setups, decryption receipts generated on a Recipient Client only reach Ledger Nodes when offline synchronization occurs; before sync, Ledger Nodes reflect issuance commitments rather than real-time decryption confirmation.

---

## 4. Watermark Robustness vs. Fidelity Trade-offs

- **Severe Distortion Limits:** Heavy cropping, extreme downscaling, aggressive print-scan-print cycles, or malicious geometric/noise attacks can degrade watermark SNR beyond Reed-Solomon recovery bounds, causing attribution confidence to drop or fail cleanly as inconclusive.
- **Collusion Thresholds:** Combining a sufficiently large number of distinct recipient copies can degrade or erase embedded markers depending on collusion-code parameters (to be measured empirically in `attacks/` and `experiments/`).

---

## 5. Cryptographic Implementation Boundary (MVP / Windows 11)

- Post-quantum algorithm support in pure Python / Windows environments depends on available bindings or standardized parameter profiles chosen in the cryptographic phase; until dedicated hardware-validated libraries are integrated and audited, cryptographic components in the MVP should be treated as research prototypes.

---

## 6. Current Phase 1 Scope Limitation

At the end of **Phase 1**, only the architectural blueprint, repository structure, packaging/pytest setup, and FastAPI `GET /health` endpoint exist. No cryptographic operations, watermarking, SQLite ledger tables, forensic extraction, CLI commands, or frontend views are implemented yet.
