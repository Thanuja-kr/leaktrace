# Local permissioned provenance

Each validator is a separate loopback HTTP process with an ephemeral port, separate ML-DSA-65 key and atomic JSON snapshot. The parent passes a random bearer token over stdin. /health, /vote and /sync are authenticated POST operations. The parent pins public keys locally. The authority registers authorized recipient public keys. No plaintext document, codeword, raw recipient name or private key enters a block.

Genesis is a deterministic trust anchor per chain. Every later block contains one signed transaction, SHA-256 ID, domain-separated Merkle leaf, root, deterministic inclusion proof, height, previous hash, UTC timestamp, proposer label and version. For a single transaction the inclusion path has zero siblings. The header hash excludes the certificate. Validator signatures cover the canonical header under a distinct domain.

1. Verify the original individual signed receipt and replicated ledger quorum.
2. Sign a second transaction binding a receipt digest and the session-specific LT2 commitment.
3. Validate history and proposal on each available validator. Persist the proposed hash at its height before signing. Refuse another hash at that height after restart.
4. Require two distinct pinned signatures, validate proof and persist certified history on at least two nodes. Only then unwrap the key. Record failure or release in SQLite separately.
5. On refresh verify full histories, reject conflicts and synchronize only a verified prefix extension consistent with durable votes.

The network assumes a trusted local authority, registry and host. No Byzantine fault tolerance is claimed. Local administrators can alter storage or keys. A partial vote interrupted before certification may stall a height and needs investigation. There is no automatic fork resolution. Validators do not re-run recipient authorization against SQLite. They verify the registered signing identity and signed commitments. Full verification is quadratic in block count due to replay scans, with linear snapshot size. Use small studies.
