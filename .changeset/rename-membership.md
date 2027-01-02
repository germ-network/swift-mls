---
"@germ-network/swift-mls": minor
---

**Breaking:** `MLS.RFC9420.Membership` is renamed `LocalClient`, also available as `MLS.LocalClient`. It holds the local client's own state in a group.

**Breaking:** `GroupError.membershipMismatch` is renamed `localClientMismatch`. `GroupError.ambiguousMembership(count:)` is removed; `insertMigratedOwnUpdate(as:)` now throws `localClientMismatch` instead. Update any `switch` or `catch` that names either one.

The snapshot format is unchanged. Restoring a snapshot with no local client now throws `SnapshotError.unexpectedlyEmpty(field: "local_clients")`, where the field was `"memberships"`.
