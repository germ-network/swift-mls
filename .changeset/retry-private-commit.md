---
"@germ-network/swift-mls": minor
---

**Breaking:** `MLS.RFC9420.CommitValidation` has a new case, `.unresolved(UnresolvedCommit)`. A private commit that opens and verifies but cannot be processed for a local reason (a by-reference proposal you do not hold, or a `psk` closure that throws or returns nil) is now held instead of rejected. Fetch what is missing and call `Group.validating(_:held:proposals:psk:)`; nothing is spent on the retry, and the original message still cannot be opened again. A commit that is invalid is still `.rejected`. Add a case to any exhaustive `switch` over `CommitValidation`.

`MLS.Slim` holds a private commit the same way: `UnresolvedMessage` now lists `missingProposals` and `preSharedKeyFailures` together with `missing`, and the retry is `validating(_:held:carrier:verifiedProposals:psk:)`. An `UnresolvedReferences` thrown by your `psk` closure is a PSK failure, not a list of missing objects.

A private commit, and a proposal in either framing, can be saved straight after `validate` or `verify` returns. `CommitValidation.archive()` (nil for `.rejected`), `ProposalVerification.archive()` (Slim) and `VerifiedProposal.archive()` return a `SecretArchive` to save with the group; `Group.validating(_:archived:…)` and `Group.verifying(_:archived:…)` load them, re-checking the sender's signature against the group's current state. An archive loads only into the same epoch of the same group, and you must load it with the same PSK values and retention; in Slim the carrier is needed on load too.

**Breaking:** `MLS.GroupError` has a new case, `notADecryptedCommit`. It is thrown by `archive()` on a commit this member sent, and by `validating(_:archived:…)` in both profiles for content in public framing, which has no decrypted private message to save. Add a case to any exhaustive `switch` over `GroupError`.

The engine now asks for external PSKs only after the proposal list, resumption PSKs, path requirements, ReInit and every path check have passed, and asks for all of them before reporting the first failure.
