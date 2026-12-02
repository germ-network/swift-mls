---
"@germ-network/swift-mls": minor
---

`MLS.Slim` (tracking draft-robert-mls-slim-01, no library product yet) gains `MLS.Slim.Group`: `create` a one-member group from a KeyPackage and its carrier, `committing` a framed, signed commit over public or private framing (with or without a path, optionally rotating the signature key) that returns the message with the `LargeObjectCarrier` of objects it references, and `PendingCommit.apply(onto:)`. The group keeps the HPKE keys and signatures its tree references. Every commit carries a framing signature, a declared deviation from -01 §9.2 recorded in `spec/README.md`. `CommitRandomness` and `CommitRejection` move to `MLSVocabulary` with unchanged `MLS.RFC9420` aliases.
