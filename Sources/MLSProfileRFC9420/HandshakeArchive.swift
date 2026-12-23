import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSGroupEngine
import MLSVocabulary
import SecretBytes

extension MLS.RFC9420 {
	enum HandshakeArchive {
		/// Disjoint from every group snapshot format (1 and 2, and Slim's 0x1_0001).
		static let currentFormat: UInt64 = 0x2_0001

		static func saved(
			_ content: AuthenticatedContent, lifetimeCheck: LifetimeCheck?
		) throws -> SecretArchive {
			try SecretArchive(
				encoding: MLS.GroupEngine.HandshakeArchive(
					format: currentFormat, content: content.mlsEncoded(),
					lifetimeCheck: lifetimeCheck))
		}

		static func loaded(_ archive: SecretArchive) throws -> (
			content: AuthenticatedContent, lifetimeCheck: LifetimeCheck
		) {
			let decoded = try MLS.GroupEngine.HandshakeArchive(
				archive, format: currentFormat,
				unsupported: { MLS.RFC9420.SnapshotError.unsupportedFormat($0) })
			return (
				try AuthenticatedContent(mlsEncoded: decoded.encodedContent),
				decoded.lifetimeCheck
			)
		}
	}
}

extension MLS.RFC9420.CommitValidation {
	public borrowing func archive() throws -> SecretArchive? {
		switch self {
		case .pending(let pending):
			guard let opened = pending.opened else {
				throw MLS.GroupError.notADecryptedCommit
			}
			return try MLS.RFC9420.HandshakeArchive.saved(
				opened.content, lifetimeCheck: opened.lifetimeCheck)
		case .unresolved(let held):
			return try MLS.RFC9420.HandshakeArchive.saved(
				held.content, lifetimeCheck: held.lifetimeCheck)
		case .rejected:
			return nil
		}
	}
}

extension MLS.RFC9420.VerifiedProposal {
	public func archive() throws -> SecretArchive {
		try MLS.RFC9420.HandshakeArchive.saved(content, lifetimeCheck: nil)
	}
}

extension MLS.RFC9420.Group {
	/// Decodes `archive`, checks it names this group and epoch and a member
	/// sender, and re-verifies the framing signature under that sender's
	/// current leaf key and this group's current context.
	func loadedHandshake(
		_ provider: any MLS.CipherSuiteProvider, _ archive: SecretArchive,
		allowingLocalSender: Bool
	) throws -> (
		content: MLS.RFC9420.AuthenticatedContent, lifetimeCheck: MLS.RFC9420.LifetimeCheck,
		sender: MLS.LeafIndex
	) {
		let (content, lifetimeCheck) = try MLS.RFC9420.HandshakeArchive.loaded(archive)
		guard content.content.epoch == context.epoch else {
			throw MLS.RFC9420.GroupError.wrongEpoch(
				expected: context.epoch, actual: content.content.epoch)
		}
		guard content.content.groupID == context.groupID else {
			throw MLS.RFC9420.GroupError.wrongGroup
		}
		guard case .member(let sender) = content.content.sender else {
			throw MLS.RFC9420.GroupError.unsupportedSender
		}
		guard
			allowingLocalSender
				|| !memberships.contains(where: { $0.leafIndex == sender })
		else { throw MLS.RFC9420.GroupError.unsupportedSender }
		guard let record = tree.leaf(at: sender) else {
			throw MLS.RFC9420.GroupError.blankSenderLeaf
		}
		let leaf = try MLS.RFC9420.LeafNode(mlsEncoded: record.encoded)
		guard let signature = content.auth.signature else {
			throw MLS.FramingError.signatureRequired
		}
		let signed = MLS.Framing.SignedContent(
			protocolVersion: .mls10, wireFormat: content.wireFormat,
			encodedContent: try content.content.mlsEncoded(),
			encodedGroupContext: content.content.sender.bindsGroupContext
				? try context.mlsEncoded() : nil)
		guard
			try MLS.verifyWithLabel(
				provider, publicKey: leaf.signatureKey, label: "FramedContentTBS",
				content: try signed.toBeSigned(), signature: signature.data)
		else { throw MLS.CryptoError.signatureVerificationFailed }
		return (content, lifetimeCheck, sender)
	}

	public func validating(
		_ provider: any MLS.CipherSuiteProvider,
		archived commit: SecretArchive,
		proposals: MLS.RFC9420.ProposalStore,
		psk: (MLS.RFC9420.PreSharedKeyIdentifier) throws -> SecretBytes?
	) throws -> MLS.RFC9420.CommitValidation {
		let loaded = try loadedHandshake(provider, commit, allowingLocalSender: false)
		guard loaded.content.wireFormat == .privateMessage else {
			throw MLS.GroupError.notADecryptedCommit
		}
		guard case .commit = loaded.content.content.content else {
			throw MLS.RFC9420.GroupError.notACommit
		}
		return commitOutcome(
			provider, content: loaded.content, sender: loaded.sender,
			proposals: proposals, psk: psk, lifetimeCheck: loaded.lifetimeCheck)
	}

	public func verifying(
		_ provider: any MLS.CipherSuiteProvider,
		archived proposal: SecretArchive
	) throws -> MLS.RFC9420.VerifiedProposal {
		let loaded = try loadedHandshake(provider, proposal, allowingLocalSender: true)
		guard case .proposal = loaded.content.content.content else {
			throw MLS.RFC9420.GroupError.notAProposal
		}
		return MLS.RFC9420.VerifiedProposal(verified: loaded.content)
	}
}
