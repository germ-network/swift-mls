---
"@germ-network/swift-mls": patch
---

`MLS.Slim` is pinned to draft-robert-mls-slim-01 in `spec/README.md`, which now lists its working interpretations of rules the draft leaves open. `spec/benchmarks.md` gains exact Slim message and carrier sizes, and `Tests/MLSVectorSupport/Vectors/slim-01/` holds test vectors the profile emits (refs, a KeyPackage batch, tree hashes, and a passive client joining from a SlimWelcome).
