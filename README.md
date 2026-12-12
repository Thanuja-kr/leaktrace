# LeakTrace

**Offline Post-Quantum Secure Document Distribution and Decryption-Time Forensic Attribution System** *(inspired by SIH26237)*

> **Current Status — Phase 1: Project Architecture and Backend Initialization**
> Only the repository structure, project configuration, architectural/security documentation, FastAPI application skeleton, and `GET /health` endpoint are implemented in Phase 1. Cryptographic encapsulation, watermarking, fingerprinting, offline ledger persistence, CLI commands, and frontend views are planned for subsequent phases.

---

## Overview

LeakTrace is designed for controlled, offline/air-gapped dissemination of sensitive documents where confidentiality in transit and at rest must be paired with verifiable **decryption-time forensic attribution**. When an authorized recipient decrypts an issued package, a copy- and session-specific forensic mark is bound to the decrypted output and committed to tamper-evident audit records, enabling downstream leakage analysis without compromising offline operability.

---

## Core Architectural Actors

1. **Distribution Authority (DA)** — Prepares source documents, provisions copy/session metadata, applies post-quantum key encapsulation and digital signatures, and publishes issuance commitments.
2. **Recipient Client (RC)** — Operates offline to verify package integrity, execute decryption, perform decryption-time forensic embedding tied to the active session, and emit verifiable decryption receipts.
3. **Ledger Nodes (LN)** — Maintain append-only, tamper-evident audit records (SQLite-backed in the MVP) containing cryptographic commitments, session records, and verification checkpoints without storing plaintext documents.
4. **Forensic Analyzer (FA)** — Inspects suspected leaked artifacts, recovers error-corrected watermark/fingerprint payloads, reconciles extracted markers against ledger records, and scores copy/session attribution confidence.
5. **Standalone Verifier (SV)** — Enables independent offline verification of package authenticity, ledger consistency/inclusion proofs, and forensic attribution bundles using public verification material alone.

See [docs/architecture.md](docs/architecture.md) for full component interactions and trust boundaries.

---

## Key MVP Constraints & Evidentiary Notice

- **Software-Managed Keys & Synthetic Documents Only (MVP):** In the MVP, all cryptographic keys are software-managed (no HSM, TPM sealing, or smartcard boundary) and all experiments and tests operate exclusively on synthetic documents. Do not use LeakTrace MVP with real classified, regulated, or production sensitive records.
- **Attribution Semantics (Non-Guilt Notice):** Forensic attribution in LeakTrace identifies an **associated document copy identifier and decryption session**, **not proof of personal guilt**. Compromised endpoints, credential theft, shared terminals, or physical capture must be investigated through corroborating organizational and digital forensics.

See [docs/limitations.md](docs/limitations.md) and [docs/threat_model.md](docs/threat_model.md) for details.

---

## Repository Structure

```text
.
├── .gitignore
├── pyproject.toml
├── requirements.txt
├── README.md
├── docs/
│   ├── architecture.md
│   ├── limitations.md
│   ├── specification.md
│   └── threat_model.md
├── src/
│   ├── __init__.py
│   ├── crypto/           # Post-quantum / symmetric primitives (future phase)
│   ├── fingerprint/      # Copy & session payload coding (future phase)
│   ├── watermark/        # Decryption-time embedding & extraction (future phase)
│   ├── ledger/           # SQLite tamper-evident ledger nodes (future phase)
│   ├── services/         # FastAPI backend services (Phase 1: main.py /health)
│   └── cli/              # CLI tooling (future phase)
├── frontend/             # HTML, CSS, JavaScript UI (future phase)
├── attacks/              # Robustness & distortion simulations (future phase)
├── experiments/          # Empirical evaluation scripts (future phase)
├── data/                 # Local synthetic/runtime workspace (gitignored outputs)
├── tests/                # Pytest test suite
├── results/              # Experiment artifacts (gitignored outputs)
├── paper/                # Research manuscript & figures
└── deploy/               # Deployment & packaging configs (future phase)
```

---

## Local Setup (Windows 11, Python 3.11)

Activate the existing virtual environment and verify dependencies:

```powershell
.\.venv\Scripts\Activate.ps1
python --version
```

Run the test suite:

```powershell
python -m pytest -v
```

Run the Phase 1 FastAPI development server:

```powershell
uvicorn src.services.main:app --reload
```

Verify the health endpoint:

```powershell
curl http://127.0.0.1:8000/health
```

Expected response:

```json
{"status":"ok","service":"LeakTrace","version":"0.1.0"}
```

---

## Documentation Index

- [Specification](docs/specification.md)
- [Architecture](docs/architecture.md)
- [Threat Model](docs/threat_model.md)
- [Limitations](docs/limitations.md)
