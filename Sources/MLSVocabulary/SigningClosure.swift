import Foundation
import MLSCodec
import MLSCrypto

extension MLS {
	/// Which of the three authoring signature sites produced a
	/// `SigningRequest` — see ADR 0002. `@nonexhaustive` (SE-0487): a future
	/// revision may add a role without breaking a closure that switches on
	/// this today, so long as it does not do so exhaustively.
	@nonexhaustive
	public enum SignatureRole: Sendable, Equatable, Hashable {
		/// The leaf's own signature (§7.3): the key the leaf's own
		/// `signature_key` field names — the NEW key when this operation is a
		/// rotation (`NewSigningIdentity`), else the signer's current one.
		case leafNode
		/// The enclosing `FramedContent`'s signature: the sender's CURRENT,
		/// pre-commit key. Receivers verify it against the sender's leaf as it
		/// stood BEFORE this operation, so this role never routes to a
		/// rotation's new key — not even on the commit that installs it.
		case framedContent
		/// `GroupInfo`'s signature: the key of the POST-commit tree's `signer`
		/// leaf. `Group.joining` verifies it against the tree AFTER the
		/// commit applies, so a rotating commit's Welcome MUST sign this with
		/// the NEW key or every join from it fails signature verification.
		case groupInfo
	}

	/// What an authoring operation hands its signer closure at the one
	/// choke point every signature funnels through (`MLS.signWithLabel`):
	/// `role` names the site, `signContent` is the already-encoded
	/// `Encode(SignContent)` bytes (`MLS.signContentBytes`) — exactly what a
	/// `CipherSuiteProvider.sign` would otherwise be handed.
	public struct SigningRequest: Sendable {
		public let role: SignatureRole
		public let signContent: Data

		public init(role: SignatureRole, signContent: Data) {
			self.role = role
			self.signContent = signContent
		}
	}

	/// A synchronous, non-escaping-in-spirit signer: named `SigningClosure`,
	/// not `Signer` — `GroupInfo.signer: LeafIndex` is a wire field set in the
	/// very function that takes this parameter, and the near-identical name
	/// would be a standing trap. See ADR 0002 for the seam this closure is
	/// the crux of; `signingKey:` stays first-class sugar over it.
	public typealias SigningClosure = (SigningRequest) throws -> Data

	/// The sink helper every authoring site funnels through: encode
	/// `SignContent` once, then hand the closure a role-tagged request.
	package static func sign(
		_ closure: SigningClosure, role: SignatureRole, label: String, content: Data
	) throws -> Data {
		try closure(
			.init(
				role: role,
				signContent: try MLS.signContentBytes(
					label: label, content: content))
		)
	}
}
