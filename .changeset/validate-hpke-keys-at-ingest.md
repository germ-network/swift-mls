---
"@germ-network/swift-mls": minor
---

Validate HPKE public keys with `CipherSuiteProvider.validateHpkePublicKey` where they enter group state (library policy, throwing `MLS.CryptoError.invalidPublicKey`): `KeyPackage.validate`, `Group.committing` (Adds, Updates, and the committer's `CommitRandomness` leaf key, before requesting signatures), `Group.processing` / `Group.validating` (Adds, Updates, and received `UpdatePath` leaf and node keys), `Group.joining` (every non-blank leaf and parent node in the joined ratchet tree), and `Group.create` (the creator's leaf encryption key).
