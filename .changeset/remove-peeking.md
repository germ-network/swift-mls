---
"@germ-network/swift-mls": minor
---

**Breaking:** removes `Group.peeking(_:_:)`, which incorrectly did not return
     the mutate state with consumed ratchet secret for the intended caller
     inside a notification preview.

     Instead, use `unprotecting(_:_:)`, or  `unprotect(_:_:)`. We defer
     persistence (e.g. for a notification extension) to the application,
     but even that use case should be interally consistent about consuming state
