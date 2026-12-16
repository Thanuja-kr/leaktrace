# LeakTrace architecture

One static frontend and one FastAPI application serve both versions. Windows CPython 3.12 runs the API in the desktop process. Edge uses a dedicated local profile. The integrated router lives under /api/v2. The launcher requests /chain/local before opening the window. Development servers initialize the network on first use.

```mermaid
flowchart LR
 UI[Existing desktop UI] --> API[FastAPI]
 API --> D[Distribution and authorized session]
 D --> individual[Signed individual ledger receipt]
 individual --> G[integrated commitment gate]
 G --> A[Validator A]
 G --> B[Validator B]
 G --> C[Validator C]
 G -->|verified and persisted quorum| K[Key unwrap]
 K --> P[individual DCT and RS then LT2 DCT]
 P --> F[Blind and statistical analysis]
 F --> E[Evidence and evaluation]
```

## Persistence
The existing SQLite schema remains intact. recipients.recipient_id and documents.document_id join through capsules. decryption_sessions.session_id references the recipient and document, stores state, fingerprint commitment, signed receipt, quorum certificate and released file path. fingerprint_records binds payloads to sessions. forensic_investigations and activity_logs retain individual history.

Each isolated run has runtime/research/<id>/study.db, its own individual keys, ledger, package files, synthetic original and copies, and state.json with steps, release IDs and measurements. Main releases use existing settings. AES-GCM encrypted .lt2 files contain per-document codebooks. Request journals record document, recipient and the resulting session. An interrupted request fails closed on reuse. The three validator snapshots map chain IDs to ordered histories and height-indexed vote hashes. The study API never mounts these directories.

Only use one backend process per runtime. In-process locking does not coordinate independent FastAPI workers.
