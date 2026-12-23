---
"@germ-network/swift-mls": minor
---

**Breaking:** `MLS.RFC9420.CommitValidation` has a new case, `.unresolved(UnresolvedCommit)`. A private commit that opens and verifies but cannot be processed for a local reason (a by-reference proposal you do not hold, or a `psk` closure that throws or returns nil) is now held instead of rejected. Fetch what is missing and call `Group.validating(_:held:proposals:psk:)`; nothing is spent on the retry, and the original message still cannot be opened again. A commit that is invalid is still `.rejected`. Add a case to any exhaustive `switch` over `CommitValidation`.

`MLS.Slim` holds the same way: `UnresolvedMessage` now lists `missingProposals` and `preSharedKeyFailures` together with `missing`, and a public Slim commit whose `psk` closure throws or returns nil now rethrows instead of being `.rejected`.

Commits and proposals can be saved straight after `validate` or `verify` returns. `CommitValidation.archive()` (nil for `.rejected`), `ProposalVerification.archive()` (Slim) and `VerifiedProposal.archive()` return a `SecretArchive` to save with the group; `Group.validating(_:archived:…)` and `Group.verifying(_:archived:…)` load them, re-checking the sender's signature against the group's current state. An archive loads only into the same epoch of the same group, and keeps the same PSK values and retention. RFC 9420 archives only private commits; Slim archives public ones too, and needs the carrier on load.

The engine now asks for external PSKs only after the proposal list, resumption PSKs, path requirements and ReInit have been checked, and asks for all of them before reporting the first failure.
