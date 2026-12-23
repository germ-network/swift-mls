---
"@germ-network/swift-mls": minor
---

**Breaking:** `proposeUpdate` and `proposingUpdate(as:)` now return a `SentProposal` (`message`, `ref`, `verified`) instead of a `(message, ref)` tuple. A member can insert `verified` into its own `ProposalStore`, so it can process a peer's commit of its own private-framed Update, which it cannot decrypt.
