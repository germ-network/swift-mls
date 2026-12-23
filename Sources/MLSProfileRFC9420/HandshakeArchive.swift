import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSGroupEngine
import MLSVocabulary
import SecretBytes

extension MLS.RFC9420 {
	/// A saved private handshake message: the opened commit or proposal with
	/// its framing signature, and the lifetime check a commit was first
	/// validated under.
	struct HandshakeArchive: Codable, Sendable {
		/// Disjoint from every group snapshot format (1 and 2, and Slim's 0x1_0001).
		static let currentFormat: UInt64 = 0x2_0001

		var format: UInt64
		@SecretField var content: SecretBytes
		var lifetime: UInt64?

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case format = 0
			case content = 1
			case lifetime = 2
		}

		init(content: AuthenticatedContent, lifetimeCheck: LifetimeCheck?) throws {
			format = Self.currentFormat
			self.content = try SecretBytes(bytes: content.mlsEncoded())
			lifetime = lifetimeCheck?.unixSeconds
		}

		init(_ archive: SecretArchive) throws {
			let probe = try archive.decode(MLS.GroupEngine.FormatProbe.self)
			guard probe.format == Self.currentFormat else {
				throw MLS.RFC9420.SnapshotError.unsupportedFormat(probe.format)
			}
			self = try archive.decode(HandshakeArchive.self)
		}

		var authenticatedContent: AuthenticatedContent {
			get throws {
				try AuthenticatedContent(
					mlsEncoded: content.withUnsafeBytes { Data($0) })
			}
		}

		var lifetimeCheck: LifetimeCheck {
			lifetime.map { .at(unixSeconds: $0) } ?? .unchecked
		}
	}
}

extension MLS.RFC9420.CommitValidation {
	public borrowing func archive() throws -> SecretArchive? {
		switch self {
		case .pending(let pending):
			guard let opened = pending.opened else {
				throw MLS.FramingError.privateMessageRequiresMemberSender
			}
			return try SecretArchive(
				encoding: MLS.RFC9420.HandshakeArchive(
					content: opened.content, lifetimeCheck: opened.lifetimeCheck
				))
		case .unresolved(let held):
			return try SecretArchive(
				encoding: MLS.RFC9420.HandshakeArchive(
					content: held.content, lifetimeCheck: held.lifetimeCheck))
		case .rejected:
			return nil
		}
	}
}

extension MLS.RFC9420.VerifiedProposal {
	public func archive() throws -> SecretArchive {
		try SecretArchive(
			encoding: MLS.RFC9420.HandshakeArchive(content: content, lifetimeCheck: nil)
		)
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
		let decoded = try MLS.RFC9420.HandshakeArchive(archive)
		let content = try decoded.authenticatedContent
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
		return (content, decoded.lifetimeCheck, sender)
	}

	public func validating(
		_ provider: any MLS.CipherSuiteProvider,
		archived commit: SecretArchive,
		proposals: MLS.RFC9420.ProposalStore,
		psk: (MLS.RFC9420.PreSharedKeyIdentifier) throws -> SecretBytes?
	) throws -> MLS.RFC9420.CommitValidation {
		let loaded = try loadedHandshake(provider, commit, allowingLocalSender: false)
		guard loaded.content.wireFormat == .privateMessage else {
			throw MLS.FramingError.privateMessageRequiresMemberSender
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
