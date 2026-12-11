---
"@germ-network/swift-mls": minor
---

`MLS.Slim` (pinned to draft-robert-mls-slim-01, no library product yet) gains SlimKeyPackage batch creation: `KeyPackage.makeBatch` builds packages from `KeyPackage.BatchEntry` values under one Merkle-rooted batch signature, with a `LargeObjectCarrier` holding every object they reference (§7.3). `UnresolvedReferences` (a set of `ReferenceID`) reports every large object a structure references but the resolver lacks, and `KeyPackageError` names the §7.1/§7.2 KeyPackage failures.
