---
"@germ-network/swift-mls": minor
---

**Breaking:** `MLS.Membership`, also available as `MLS.RFC9420.Membership`, is renamed `LocalClient`. It holds the local client's own state in a group. Snapshots are unchanged.

**Breaking:** `GroupError.membershipMismatch` is renamed `localClientMismatch`. It also replaces `GroupError.ambiguousMembership(count:)`, which is removed. Update any `switch` or `catch` that names either one.
