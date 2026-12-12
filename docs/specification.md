# LeakTrace System Specification

## 1. Purpose and Scope

LeakTrace is an offline, post-quantum secure document distribution and decryption-time forensic attribution system inspired by problem statement **SIH26237**. It addresses scenarios in which sensitive organizational documents must be distributed across disconnected, air-gapped, or intermittently connected environments while preserving:

1. **Confidentiality** in transit and at rest using hybrid or post-quantum cryptographic protection.
2. **Authenticity and Non-Repudiation** of issued packages via digital signatures and tamper-evident commitments.
3. **Decryption-Time Forensic Attribution** that binds a unique copy and session marker directly into the document artifact when decrypted.
4. **Independent Auditability** via offline ledger commitments and standalone verification without exposing plaintext content to auditors or ledger nodes.

> **Phase 1 Implementation Status:** Only project scaffolding, documentation, pytest configuration, and the FastAPI `GET /health` endpoint (`status="ok"`, `service="LeakTrace"`, `version="0.1.0"`) are implemented in Phase 1. Subsystems described in Sections 3–5 define the target architecture for subsequent implementation phases.

---

## 2. Design Principles

- **Offline-First Operation:** All distribution, decryption, ledger validation, and forensic analysis workflows must operate without mandatory live Internet or cloud connectivity.
- **Plaintext Isolation from Ledger:** Ledger nodes store cryptographic hashes, commitments, public verification material, and session metadata — never raw source or decrypted documents.
- **Decryption-Time Binding:** Forensic watermarking and fingerprinting occur at decryption/rendering time rather than solely at pre-distribution packaging, linking recovered leaks to a specific decryption session context.
- **Modular Cryptographic Agility:** Cryptographic primitives, ECC/watermark encoders, and ledger storage are isolated behind clean Python package boundaries (`src/crypto`, `src/fingerprint`, `src/watermark`, `src/ledger`).

---

## 3. Target System Requirements (Multi-Phase Roadmap)

### 3.1 Phase 1 (Implemented Baseline)

- Python 3.11 backend built with FastAPI and SQLite-ready package layout.
- Pytest test infrastructure configured in `pyproject.toml`.
- `GET /health` returning HTTP `200` with JSON body `{"status": "ok", "service": "LeakTrace", "version": "0.1.0"}`.
- Core architectural, threat model, specification, and limitation documentation.

### 3.2 Planned Functional Modules (Future Phases)

- **Cryptographic Layer (`src/crypto`):**
  - Hybrid/post-quantum key encapsulation and authenticated symmetric document encryption.
  - Package signing and public-key signature verification.
- **Fingerprinting Layer (`src/fingerprint`):**
  - Compact payload schema encoding document ID, copy ID, session ID, timestamp/epoch, and error-correcting redundancy (e.g., Reed-Solomon).
- **Watermarking Layer (`src/watermark`):**
  - Decryption-time multi-domain embedding for synthetic documents (e.g., structural/PDF and frequency/spatial image layers) designed for extraction after benign or adversarial transformations.
- **Audit Ledger Layer (`src/ledger`):**
  - SQLite-backed append-only ledger node storage supporting hash chaining, signed checkpoints, and cross-node consistency verification.
- **Service, CLI, and UI Layers (`src/services`, `src/cli`, `frontend`):**
  - REST APIs and CLI workflows for Distribution Authority, Recipient Client, Ledger Nodes, Forensic Analyzer, and Standalone Verifier, followed by an HTML/CSS/JavaScript frontend.

---

## 4. MVP Boundaries & Operational Rules

1. **Software-Managed Keys Only:** The LeakTrace MVP manages all cryptographic keys in software files/memory on local workstations. Hardware Security Modules (HSMs), smartcards, and hardware enclaves (TPM/TEE) are out of scope for the MVP.
2. **Synthetic Documents Only:** All validation, watermarking benchmarks, attack simulations, and demonstration runs in the MVP must use synthetic test documents exclusively. LeakTrace MVP is not hardened for classified, export-controlled, or personally identifiable production records.
3. **Storage & Stack:** Local runtime persistence uses SQLite databases and filesystem artifacts excluded from version control via `.gitignore`.

---

## 5. Evidentiary and Legal Semantics

Forensic attribution produced by LeakTrace links an analyzed artifact to an **associated issued copy and decryption session record** (with confidence metrics and cryptographic verification status).

**Attribution does NOT constitute standalone proof of personal guilt.** A match indicates that an artifact likely originated from a particular copy/session context, which could involve authorized user negligence, unauthorized physical shoulder-surfing/photography, stolen credentials, or a compromised client endpoint. Conclusions regarding human responsibility require independent operational, device, and chain-of-custody investigation.
