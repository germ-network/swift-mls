---
"@germ-network/swift-mls": minor
---

**Breaking:** constructing a private commit in `MLS.RFC9420` now spends your next handshake key on your own group, instead of returning the updated group in a `Transition`. `Group.committing(…)` and `Group.committing(as:…)` become `mutating commit(…)` and `commit(as:…)`, and return the `SentCommit`. `Group.proposingUpdate(as:)` is renamed `proposeUpdate(as:)`. The group must be a `var` under either framing.

Save the group before you transmit the message, then apply `SentCommit.pending` once the Delivery Service accepts the commit; the epoch advances only then. A public commit leaves the group unchanged, and so does a throw, now also from `proposeUpdate`. Copy the group first if you need the state from before the call.

Look up whatever your `sign` and `psk` closures need before the call: they run while the group is being modified, so they cannot read that same group. The compiler rejects this for a local variable, but for a class property it traps at runtime.

`MLS.Slim.Group` (unreleased) works the same way: `commit`, `propose` and `proposeUpdate` are mutating and return the `SentCommit` or `SentProposal`. In both profiles, an Update proposal keeps its new secret key in the group under either framing, so save the group before transmitting that too.
