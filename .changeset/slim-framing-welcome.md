---
"@germ-network/swift-mls": minor
---

`MLS.Slim` (pinned to draft-robert-mls-slim-01, no library product yet) gains the §9–§9.2 framing structures (`Proposal`, `ProposalOrRef`, `Commit`, `UpdatePath`, `FramedContent`, `FramedContentAuthData`, `AuthenticatedContent`, `PublicMessage`, `PrivateMessageContent`), the §5.3 `GroupInfo`, the §8 `Welcome` family with an open `RecipientIdentifierType`, the §12–§14 extensions and the §11 `Message` with its five wire formats. Each `SignatureOrRef` is checked against its `Envelope` (clear or encrypted) on encode and decode. A commit's framing signature is absent exactly when §9.2 requires it. `PrivateMessage` now lives in MLSFraming as `MLS.PrivateMessage`; `MLS.RFC9420.PrivateMessage` is a typealias for it, with no change to the RFC 9420 API.
