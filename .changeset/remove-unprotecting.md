---
"@germ-network/swift-mls": minor
---

**Breaking:** `MLS.RFC9420.Group.unprotecting(_:_:)` is removed; use `unprotect(_:message:)`. To decrypt without changing a stored group, call it on a copy and keep using that copy. Keep the earlier group, or its stored Snapshot, until the new state is saved.
