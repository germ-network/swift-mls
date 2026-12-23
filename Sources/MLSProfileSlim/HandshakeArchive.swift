import Foundation
import MLSCodec
import MLSCrypto
import MLSGroupEngine
import MLSVocabulary
import SecretBytes

extension MLS.Slim {
	struct HandshakeArchive: Codable, Sendable {
		/// Disjoint from every group snapshot format and from the RFC 9420 handshake archive (0x2_0001).
		static let currentFormat: UInt64 = 0x2_0002

		var format: UInt64
		@SecretField var content: SecretBytes
		var lifetime: UInt64?

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case format = 0
			case content = 1
			case lifetime = 2
		}

		init(content: AuthenticatedContent, lifetimeCheck: MLS.LifetimeCheck?) throws {
			format = Self.currentFormat
			self.content = try SecretBytes(bytes: content.mlsEncoded())
			lifetime = lifetimeCheck?.unixSeconds
		}

		init(_ archive: SecretArchive) throws {
			let probe = try archive.decode(MLS.GroupEngine.FormatProbe.self)
			guard probe.format == Self.currentFormat else {
				throw MLS.SnapshotError.unsupportedFormat(probe.format)
			}
			self = try archive.decode(HandshakeArchive.self)
		}

		var authenticatedContent: AuthenticatedContent {
			get throws {
				try AuthenticatedContent(
					mlsEncoded: content.withUnsafeBytes { Data($0) })
			}
		}

		var lifetimeCheck: MLS.LifetimeCheck {
			lifetime.map { .at(unixSeconds: $0) } ?? .unchecked
		}
	}
}

extension MLS.Slim.UnresolvedMessage {
	func archive() throws -> SecretArchive {
		try SecretArchive(
			encoding: MLS.Slim.HandshakeArchive(
				content: frame.content, lifetimeCheck: lifetimeCheck))
	}
}

extension MLS.Slim.CommitValidation {
	public borrowing func archive() throws -> SecretArchive? {
		switch self {
		case .pending(let pending):
			guard let opened = pending.opened else {
				throw MLS.GroupError.notADecryptedCommit
			}
			return try SecretArchive(
				encoding: MLS.Slim.HandshakeArchive(
					content: opened.content, lifetimeCheck: opened.lifetimeCheck
				))
		case .unresolved(let held):
			return try held.archive()
		case .rejected:
			return nil
		}
	}
}

extension MLS.Slim.ProposalVerification {
	public func archive() throws -> SecretArchive? {
		switch self {
		case .verified(let verified): try verified.archive()
		case .unresolved(let held): try held.archive()
		case .rejected: nil
		}
	}
}

extension MLS.Slim.VerifiedProposal {
	public func archive() throws -> SecretArchive {
		try SecretArchive(
			encoding: MLS.Slim.HandshakeArchive(content: content, lifetimeCheck: nil))
	}
}

extension MLS.Slim.Group {
	/// Decodes `archive`, checks it names this group and epoch and a member
	/// sender, and for a private message re-verifies the inline framing
	/// signature under that sender's current leaf key and this group's current
	/// context. A public message's signature_ref is verified by the outcome
	/// functions, which resolve it from the carrier.
	func loadedHandshake(
		_ provider: any MLS.CipherSuiteProvider, _ archive: SecretArchive,
		allowingLocalSender: Bool
	) throws -> (frame: Frame, lifetimeCheck: MLS.LifetimeCheck) {
		let decoded = try MLS.Slim.HandshakeArchive(archive)
		let content = try decoded.authenticatedContent
		guard content.content.epoch == context.epoch else {
			throw MLS.GroupError.wrongEpoch(
				expected: context.epoch, actual: content.content.epoch)
		}
		guard content.content.groupID == context.groupID else {
			throw MLS.GroupError.wrongGroup
		}
		guard case .member(let sender) = content.content.sender else {
			throw MLS.GroupError.unsupportedSender
		}
		guard allowingLocalSender || sender != myLeafIndex else {
			throw MLS.GroupError.unsupportedSender
		}
		guard let view = core.memberViews[sender] else {
			throw MLS.GroupError.blankSenderLeaf
		}
		if content.wireFormat == MLS.Slim.Envelope.encrypted.wireFormat {
			guard case .signature(let signature) = content.auth.signature,
				try MLS.verifyWithLabel(
					provider, publicKey: view.signatureKey,
					label: "FramedContentTBS",
					content: try content.content.signedContent(
						wireFormat: content.wireFormat,
						groupContext: context
					).toBeSigned(), signature: signature.data)
			else { throw MLS.CryptoError.signatureVerificationFailed }
		}
		return (
			Frame(content: content, sender: sender, signatureKey: view.signatureKey),
			decoded.lifetimeCheck
		)
	}

	/// The public message `frame` was, for verifying its signature_ref.
	func publicMessage(of frame: Frame) -> MLS.Slim.PublicMessage? {
		frame.content.wireFormat == MLS.Slim.Envelope.clear.wireFormat
			? MLS.Slim.PublicMessage(
				content: frame.content.content, auth: frame.content.auth,
				membershipTag: nil)
			: nil
	}

	public func validating(
		_ provider: any MLS.CipherSuiteProvider,
		archived commit: SecretArchive,
		carrier: MLS.Slim.LargeObjectCarrier,
		verifiedProposals: [MLS.Slim.VerifiedProposal] = [],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil }
	) throws -> MLS.Slim.CommitValidation {
		let loaded = try loadedHandshake(provider, commit, allowingLocalSender: false)
		guard case .commit = loaded.frame.content.content.content else {
			throw MLS.GroupError.notACommit
		}
		if let message = publicMessage(of: loaded.frame) {
			return try commitOutcome(
				provider, loaded.frame, carrier: carrier,
				verifiedProposals: verifiedProposals, psk: psk,
				lifetimeCheck: loaded.lifetimeCheck, verifying: message)
		}
		return privateCommitOutcome(
			provider, loaded.frame, carrier: carrier,
			verifiedProposals: verifiedProposals, psk: psk,
			lifetimeCheck: loaded.lifetimeCheck)
	}

	public func verifying(
		_ provider: any MLS.CipherSuiteProvider,
		archived proposal: SecretArchive,
		carrier: MLS.Slim.LargeObjectCarrier
	) throws -> MLS.Slim.ProposalVerification {
		let loaded = try loadedHandshake(provider, proposal, allowingLocalSender: true)
		guard case .proposal = loaded.frame.content.content.content else {
			throw MLS.GroupError.notAProposal
		}
		if let message = publicMessage(of: loaded.frame) {
			return try proposalOutcome(
				provider, loaded.frame, carrier: carrier, verifying: message)
		}
		return privateProposalOutcome(provider, loaded.frame, carrier: carrier)
	}
}
