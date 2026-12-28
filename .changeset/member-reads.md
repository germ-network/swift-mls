---
"@germ-network/swift-mls": minor
---

`MLS.RFC9420.Group` gains `roster`, its current members in leaf order, and `leafNode(at:)`, one member's `LeafNode`. They replace reads through `Group.tree`, which is now package-only.
