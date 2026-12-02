---
"@germ-network/swift-mls": minor
---

`MLS.Slim` (tracking draft-robert-mls-slim-01, no library product yet) gains the §9–§9.2 framing structures (`Proposal`, `ProposalOrRef`, `Commit`, `UpdatePath`, `FramedContent`, `FramedContentAuthData`, `AuthenticatedContent`, `PublicMessage`, `PrivateMessageContent`), the §5.3 `GroupInfo`, the §8 `Welcome` family with an open `RecipientIdentifierType`, the §12–§14 extensions and the §11 `Message` with its five wire formats. Each `SignatureOrRef` is checked against its `Envelope` (clear or encrypted) on encode and decode. Commits must carry a framing signature: the §9.4 single-signature construction is rejected, a declared deviation. `PrivateMessage` now lives in MLSFraming as `MLS.PrivateMessage`; `MLS.RFC9420.PrivateMessage` is a typealias for it, with no change to the RFC 9420 API.
