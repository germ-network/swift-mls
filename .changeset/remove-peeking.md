---
"@germ-network/swift-mls": minor
---

**Breaking:** removes `Group.peeking(_:_:)`, which incorrectly did not return
     the mutated state with consumed ratchet secret for the intended caller
     inside a notification preview.

     Instead, for Application Messages, use `unprotecting(_:_:)`, or `unprotect(_:message:)`.
     We defer persistence (e.g. for a notification extension) to the application,
     but even that use case should be internally consistent about consuming state

**Breaking:** `MLS.RFC9420.Group.unprotecting` and `unprotect` accept application messages only and throw `wrongContentType` for anything else. Use `verify(_:decryptingProposal:)` for proposals and `validate(_:decryptingCommit:proposals:psk:lifetimeCheck:)` for commits. `Unprotected.content` is now `applicationData: Data`, and `UnprotectedContent` is removed.
