# LeakTrace Architecture

## 1. Architectural Overview

LeakTrace separates responsibilities across five logical components so that document confidentiality, audit integrity, forensic extraction, and third-party verification do not depend on a single monolithic trusted store or online connectivity.

```mermaid
flowchart LR
    DA["Distribution Authority (DA)"]
    RC["Recipient Client (RC)"]
    LN["Ledger Nodes (LN - SQLite)"]
    FA["Forensic Analyzer (FA)"]
    SV["Standalone Verifier (SV)"]

    DA -->|"Encrypted & Signed Package (Offline Media / LAN)"| RC
    DA -->|"Issuance Commitments & Public Anchors"| LN
    RC -->|"Decryption Session Receipt / Commitment (Sync)"| LN
    RC -->|"Decrypted + Watermarked Artifact"| LEAK["Suspected Leaked Artifact"]
    LEAK -->|"Captured Sample"| FA
    LN -->|"Committed Metadata & Hashes"| FA
    FA -->|"Attribution Report & Proof Bundle"| SV
    LN -->|"Ledger Checkpoints & Inclusion Proofs"| SV
```

> **implementation Implementation Note:** Currently, only the FastAPI service scaffold in `src/services/main.py` (`GET /health`) and Python package namespaces exist. The five logical roles below define the target architecture to be implemented incrementally across later phases.

---

## 2. Core System Components

### 2.1 Distribution Authority (DA)

- **Role:** Authoritative issuer of protected document packages.
- **Responsibilities:**
  - Ingests synthetic source documents and assigns immutable document and copy identifiers.
  - Generates or derives per-package symmetric content-encryption keys and wraps them using recipient post-quantum/hybrid encapsulation keys.
  - Embeds pre-decryption forensic binding parameters and signs the encrypted distribution envelope.
  - Publishes issuance commitments (document hash, copy commitment, key/policy metadata, and DA signature — never plaintext) to Ledger Nodes.
- **Trust Boundary:** Must safeguard DA signing keys and unwatermarked source master files. In the prototype, DA keys are software-managed.

### 2.2 Recipient Client (RC)

- **Role:** Offline consumer environment where an authorized recipient accesses an assigned document copy.
- **Responsibilities:**
  - Verifies DA signature and package integrity prior to decryption.
  - Unwraps the content key using the recipient's software-managed decryption key.
  - Initiates a decryption session (generating a session nonce/ID and timestamp) and triggers **decryption-time forensic embedding**, producing a copy- and session-bound output artifact.
  - Records a cryptographic decryption-session receipt for asynchronous synchronization to Ledger Nodes when offline transfer occurs.
- **Trust Boundary:** Operates on the recipient's local workstation (Windows 11 in target environment). Plaintext briefly exists in memory/output once decrypted; therefore, software-only clients cannot fully prevent privileged OS memory/screen capture.

### 2.3 Ledger Nodes (LN)

- **Role:** Tamper-evident, decentralized or replicated audit log maintaining issuance and session commitments.
- **Responsibilities:**
  - Stores append-only hash-chained entries in SQLite databases per node.
  - Records issuance anchors, public verification keys/fingerprints, decryption-session receipts (where synced), and periodic signed checkpoints.
  - Enforces append-only integrity checks and enables cross-node consistency comparison in offline or sneakernet sync topologies.
- **Privacy Guarantee:** Ledger Nodes never store plaintext document contents or recipient private keys.

### 2.4 Forensic Analyzer (FA)

- **Role:** Investigative extraction and attribution engine for suspected leaked documents or images.
- **Responsibilities:**
  - Accepts candidate leaked artifacts (e.g., synthetic PDFs, exported pages, screenshots, re-compressed/cropped images).
  - Applies geometric synchronization, signal extraction, and error-correcting decoding to recover candidate fingerprint payloads.
  - Queries Ledger Node commitments to map recovered identifiers to an associated document copy and decryption session.
  - Emits a structured attribution report containing confidence scores, error-correction statistics, and cryptographic linkage evidence, explicitly scoped to **copy/session identification rather than personal guilt**.

### 2.5 Standalone Verifier (SV)

- **Role:** Minimal-trust offline verification utility for auditors, oversight teams, or external reviewers.
- **Responsibilities:**
  - Independently verifies DA package signatures, ledger hash-chain continuity, Merkle/inclusion proofs, and Forensic Analyzer attribution evidence bundles.
  - Requires only public keys, ledger checkpoints, and exported proof artifacts — no access to DA private keys, recipient private keys, or original plaintext documents.

---

## 3. Codebase Package Mapping

| Directory / Package | Planned Responsibility | implementation Status |
|---|---|---|
| `src/crypto/` | Post-quantum KEM/signature adapters & symmetric AEAD | Package initialized (`__init__.py` only) |
| `src/fingerprint/` | Copy/session payload encoding & Reed-Solomon ECC | Package initialized (`__init__.py` only) |
| `src/watermark/` | Decryption-time embedding & forensic extraction | Package initialized (`__init__.py` only) |
| `src/ledger/` | SQLite hash-chained ledger node & proof engine | Package initialized (`__init__.py` only) |
| `src/services/` | FastAPI application and component endpoints | `main.py` with `GET /health` implemented |
| `src/cli/` | Operator & standalone verifier CLI commands | Package initialized (`__init__.py` only) |
| `frontend/` | HTML/CSS/JavaScript web interface | Empty scaffold directory |
| `attacks/` | Distortion & collusion test harnesses | Empty scaffold directory |
| `experiments/` | Quantitative robustness & latency experiments | Empty scaffold directory |
| `tests/` | Automated unit & integration tests (`pytest`) | `test_health.py` implemented |

---

## 4. Software & Data Constraints

- **Key Management:** Software-managed keys stored locally in excluded directories (`*.key`, `*.pem`, `keys/`). Hardware isolation is not assumed in the prototype.
- **Documents:** Only synthetic documents are generated and processed in testing and evaluation.
- **Attribution Scope:** Output identifies an associated copy and decryption session record, not proof of personal guilt.
