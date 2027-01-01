---
"@germ-network/swift-mls": minor
---

**Breaking:** an `MLS.RFC9420.Group` now holds exactly one local client. If a device has two clients in the same group, keep a separate `Group` for each. They share nothing: each processes every commit, spends its own keys, and is saved as its own snapshot.

`Group.committing(as:…)`, `Group.proposingUpdate(as:…)` and `Group.protect(as:…)` are removed; call the forms without `as:`. `Group.memberships` and `Group.soleMembership` are removed; `myLeafIndex` still names your leaf.

The snapshot format is unchanged, and archives of a group with one local client restore as before. Restoring a snapshot with more than one local client now throws the new `SnapshotError.multipleLocalClients(count:)`. No library operation could put a second client in a group, so only a snapshot assembled some other way is affected.

`GroupError.multipleMembershipsUnsupported` and `GroupError.divergentCommitSecret` are removed. Update any `switch` that names them, and add a case to any exhaustive `switch` over `SnapshotError`.
