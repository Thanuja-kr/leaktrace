# LeakTrace blockchain validation

Each study has deterministic genesis, SHA-256 linked headers, signed transactions, Merkle roots and inclusion proofs. The three validators have separate process identities, signing keys, vote histories and storage. Two distinct ML-DSA approvals and at least two persisted copies are required before release. Each current block contains a single transaction, so its Merkle inclusion path has no siblings.

The isolated automatic run verified five post-genesis blocks in 177.24 ms. Serialized history occupied 94,512 bytes. The independent check of a modified root on a disposable copy rejected the header. All three validators reported integrity success at height five for a previously saved study after restart. Their tip hashes agreed.

Regression tests exercised duplicate transaction rejection, malformed proofs, invalid votes, unavailable validators, synchronization and persistent conflict refusal. The separate outage drill previously committed with one node unavailable, refused key release with two offline and synchronized all nodes to height two.

The authority, registry and validators share one laptop. This demonstrates permissioned approvals under local trust assumptions. It does not prove Byzantine fault tolerance or independent administration. A valid record supports issuance only.
