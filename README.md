# LeakTrace

**Secure Distribution. Verifiable Attribution.**

Open LeakTrace from the Windows desktop shortcut or Launch_LeakTrace.bat. Use Setup_LeakTrace.bat for first installation only. See [Desktop instructions](DESKTOP.md) and [Measured research results](LeakTrace_Research_Results/Experimental_Results.pdf).

## Overview

LeakTrace supports controlled local distribution of sensitive documents where confidentiality in transit and at rest must be paired with verifiable **decryption-time forensic attribution**. When an authorized recipient decrypts an issued package, a copy- and session-specific forensic mark is bound to the decrypted output and committed to tamper-evident audit records, enabling downstream leakage analysis without compromising offline operability.

---

## Core Architectural Actors

1. **Distribution Authority (DA)** — Prepares source documents, provisions copy/session metadata, applies post-quantum key encapsulation and digital signatures, and publishes issuance commitments.
2. **Recipient Client (RC)** — Operates offline to verify package integrity, execute decryption, perform decryption-time forensic embedding tied to the active session, and emit verifiable decryption receipts.
3. **Ledger Nodes (LN)** — Maintain append-only, tamper-evident audit records (SQLite-backed in the prototype) containing cryptographic commitments, session records, and verification checkpoints without storing plaintext documents.
4. **Forensic Analyzer (FA)** — Inspects suspected leaked artifacts, recovers error-corrected watermark/fingerprint payloads, reconciles extracted markers against ledger records, and reports candidate scores and abstentions.
5. **Standalone Verifier (SV)** — Enables independent offline verification of package authenticity, ledger consistency/inclusion proofs, and forensic attribution bundles using public verification material alone.

See [docs/architecture.md](docs/architecture.md) for full component interactions and trust boundaries.

---

## Key Constraints & Evidentiary Notice

- **Software-Managed Keys & Synthetic Documents Only:** In the prototype, all cryptographic keys are software-managed (no HSM, TPM sealing, or smartcard boundary) and all experiments and tests operate exclusively on synthetic documents. Do not use LeakTrace with real classified, regulated, or production sensitive records.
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
│   ├── crypto/           # Post-quantum / symmetric primitives
│   ├── fingerprint/      # Copy & session payload coding
│   ├── watermark/        # Decryption-time embedding & extraction
│   ├── ledger/           # SQLite tamper-evident ledger nodes
│   ├── services/         # FastAPI backend services (implementation: main.py /health)
│   └── cli/              # CLI tooling
├── frontend/             # HTML, CSS, JavaScript UI
├── attacks/              # Robustness & distortion simulations
├── experiments/          # Empirical evaluation scripts
├── data/                 # Local synthetic/runtime workspace (gitignored outputs)
├── tests/                # Pytest test suite
├── results/              # Experiment artifacts (gitignored outputs)
├── paper/                # Research manuscript & figures
└── deploy/               # Deployment & packaging configs
```

---

## Local operation

Use the existing Windows CPython environment. Installation may require package downloads. Everyday operation uses local files and loopback connections. The desktop startup checks the database, application service and validator quorum. The developer browser URL is http://127.0.0.1:8000.

Run regression tests using Run_All_Tests.bat. For browser access without the desktop launcher, run the following from the project directory with the desktop closed.

~~~powershell
.\.venv312\Scripts\python.exe -m uvicorn src.services.main:app --host 127.0.0.1 --port 8000
~~~

## Documentation Index

- [Specification](docs/specification.md)
- [Architecture](docs/architecture.md)
- [Threat Model](docs/threat_model.md)
- [Limitations](docs/limitations.md)
