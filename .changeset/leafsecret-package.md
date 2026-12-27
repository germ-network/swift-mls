---
"@germ-network/swift-mls": minor
---

**Breaking:** removes `MLS.KeySchedule.leafSecret(_:encryptionSecret:leafIndex:numLeaves:)`, with no public replacement. It walked the secret tree from `encryption_secret` on every call and deleted nothing, so it was not a conforming §9.2 secret-tree store. The ratchet functions (`handshakeRatchetSecret`, `applicationRatchetSecret`, `ratchetStep`) stay public.
