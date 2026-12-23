---
"@germ-network/swift-mls": minor
---

**Breaking:** receiving a private commit or proposal in `MLS.RFC9420` now spends the sender's key on your own group, instead of returning the updated group in a `Transition`. `Group.validating(_:commit:proposals:psk:lifetimeCheck:)` for a `PrivateMessage` becomes `mutating validate(_:decryptingCommit:proposals:psk:lifetimeCheck:)` and returns the `CommitValidation`; `Group.verifying(_:proposal:)` for a `PrivateMessage` becomes `mutating verify(_:decryptingProposal:)` and returns the `VerifiedProposal`. The group must be a `var`. Once the message opens, the key is spent whether the result is `.pending` or `.rejected`; a throw leaves the group unchanged. Copy the group first if you need the state from before the call. The `PublicMessage` overloads are unchanged. Resolve whatever your `psk` closure needs before the call: the closure runs while the group is being modified, so it cannot read that same group.

`MLS.Slim.Group` (unreleased) has the same two entries, `mutating validate(_:commit:carrier:verifiedProposals:psk:lifetimeCheck:)` and `mutating verify(_:proposal:carrier:)`, for both framings, so the group must be a `var` there for public messages too.
