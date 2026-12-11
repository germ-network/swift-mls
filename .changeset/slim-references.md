---
"@germ-network/swift-mls": minor
---

Add the `MLSProfileSlim` target (`MLS.Slim`, pinned to draft-robert-mls-slim-01, no library product yet): the five large-object reference types plus the SlimKeyPackageRef label, `SignatureOrRef`, the `LargeObjectCarrier` codec, and a `LargeObjectResolver` that resolves references by recomputing them and distinguishes unresolved from invalid. `MLSExtensions` gains `AppDataDictionary` (draft-ietf-mls-extensions-09 §4.6).
