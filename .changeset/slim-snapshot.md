---
"@germ-network/swift-mls": minor
---

`MLS.Slim.Group` gains `archive()` and `restore(from:_:)`: a Slim group persists to a `SecretArchive` and restores to an equal group, including its member roster and the HPKE keys and signatures its tree references. The format is specified in `spec/snapshot-slim.md` (draft, no stability across draft revisions). RFC 9420 snapshot bytes are unchanged.
