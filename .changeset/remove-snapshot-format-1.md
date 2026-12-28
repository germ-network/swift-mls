---
"@germ-network/swift-mls": minor
---

**Breaking:** `MLS.RFC9420.Group.restore(from:)` no longer decodes snapshot format 1, which every release through v0.2.0 did. A format-1 archive now throws `SnapshotError.unsupportedFormat(1)`. This package writes format 2 only, and `restore` decodes those snapshots as before.

**Breaking:** `MLS.SnapshotError` drops the `pendingUpdatesUnsupported` case, which nothing threw. Remove it from any `switch` or `catch` that names it.
