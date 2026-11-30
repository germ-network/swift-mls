---
"@germ-network/swift-mls": minor
---

The RFC 9420 ratchet-tree node API is now package-only (`Node`, `NodeType`, `ParentNode`, `decodeRatchetTree`, `GroupInfo.ratchetTreeExtension()`, `UpdatePathNode.pathNode`, `Group.tree`, `PendingCommit.newTree` and related); tree bytes stay readable through `GroupInfo.extensions`. The TreeKEM tree types are generic over a commitment slot and package-only. `TreeError` gains `unresolvedEncryptionKeys` and `unresolvedPathSecretCiphertext`, which breaks exhaustive switches. `Group.joining`'s `externalTree` now takes the TLS-encoded `ratchet_tree` bytes. `UpdatePathNode.init(_:)` is removed.
