---
"@germ-network/swift-mls": patch
---

In optimized builds, a value you read from a commit, join or transition now stays valid after you consume that commit, join or transition. For example, reading `sent.welcome` and then calling `sent.takePending()` could crash the compiler, or build and then use freed memory. Whether a call site was affected depended on how it used the value.

The cause is a Swift optimizer bug (swiftlang/swift#94755), seen with Swift 6.3.3 through 6.4.4. The fix covers the public properties of `SentCommit`, `PendingCommit`, `PendingJoin` and `Transition` in `MLS.RFC9420`, their `MLS.Slim` (unreleased) counterparts, and `MLS.Combiner.PendingJoinPair`. Your code does not need to change, and you can remove any `@_optimize(none)` you added to work around this.
