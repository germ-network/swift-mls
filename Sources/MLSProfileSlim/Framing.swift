import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSTreeMath
import MLSVocabulary

extension MLS.Slim {
	/// -01 §9.2's `SlimProposal`: RFC 9420's `Proposal` with Add carrying a
	/// ``KeyPackage`` and Update a ``LeafNode``; "Other proposal variants are
	/// unchanged". A proposal type with no typed arm, other than 0, decodes
	/// as ``custom(type:body:)``.
	public enum Proposal: Sendable, Equatable {
		case add(KeyPackage)
		case update(LeafNode)
		case remove(MLS.LeafIndex)
		case preSharedKey(MLS.PreSharedKeyIdentifier)
		case reInit(MLS.ReInitProposal)
		case externalInit(MLS.ExternalInitProposal)
		case groupContextExtensions([MLS.Extension])
		/// draft-ietf-mls-extensions-09 §4.7's `AppDataUpdate` (0x0008).
		case appDataUpdate(MLS.Extensions.AppDataUpdate)
		/// A proposal type this package has no typed arm for, encoded as
		/// `type || opaque body<V>`. -01 and RFC 9420 §12.1 prescribe no body
		/// framing for such types; the `opaque<V>` wrapper is this package's
		/// reading, not the draft's. A type
		/// with a typed arm or type 0 is not a custom type and fails to encode.
		/// The group's classifier decides whether a custom type edits the tree.
		case custom(type: MLS.ProposalType, body: Data)

		public var proposalType: MLS.ProposalType {
			switch self {
			case .add: .init(.add)
			case .update: .init(.update)
			case .remove: .init(.remove)
			case .preSharedKey: .init(.preSharedKey)
			case .reInit: .init(.reInit)
			case .externalInit: .init(.externalInit)
			case .groupContextExtensions: .init(.groupContextExtensions)
			case .appDataUpdate: .init(.appDataUpdate)
			case .custom(let type, _): type
			}
		}
	}

	/// RFC 9420 §12.4's `ProposalOrRef` over ``Proposal`` (-01 §9). The
	/// reference is RFC 9420's `ProposalRef`; see
	/// ``AuthenticatedContent/proposalRef(_:)`` for what it hashes.
	public enum ProposalOrRef: Sendable, Equatable {
		case proposal(Proposal)
		case reference(MLS.HashReference)
	}

	/// -01 §9:
	/// ```
	/// struct {
	///   HPKEPublicKeyRef  encryption_key_ref;
	///   HPKECiphertextRef encrypted_path_secret_refs<V>;
	/// } SlimUpdatePathNode;
	/// ```
	public struct UpdatePathNode: Hashable, Sendable {
		public var encryptionKeyRef: HPKEPublicKeyRef
		public var encryptedPathSecretRefs: [HPKECiphertextRef]

		public init(
			encryptionKeyRef: HPKEPublicKeyRef,
			encryptedPathSecretRefs: [HPKECiphertextRef]
		) {
			self.encryptionKeyRef = encryptionKeyRef
			self.encryptedPathSecretRefs = encryptedPathSecretRefs
		}
	}

	/// -01 §9: `struct { SlimLeafNode leaf_node; SlimUpdatePathNode
	/// nodes<V>; } SlimUpdatePath;`
	public struct UpdatePath: Equatable, Sendable {
		public var leafNode: LeafNode
		public var nodes: [UpdatePathNode]

		public init(leafNode: LeafNode, nodes: [UpdatePathNode]) {
			self.leafNode = leafNode
			self.nodes = nodes
		}
	}

	/// -01 §9: `struct { ProposalOrRef proposals<V>; optional<SlimUpdatePath>
	/// path; } SlimCommit;`
	public struct Commit: Equatable, Sendable {
		public var proposals: [ProposalOrRef]
		public var path: UpdatePath?

		public init(proposals: [ProposalOrRef], path: UpdatePath?) {
			self.proposals = proposals
			self.path = path
		}
	}

	/// The `select (content_type)` body of -01 §9.2's `SlimFramedContent`
	/// and `SlimPrivateMessageContent`.
	public enum Content: Sendable, Equatable {
		case application(Data)
		case proposal(Proposal)
		case commit(Commit)

		public var contentType: MLS.ContentType {
			switch self {
			case .application: .application
			case .proposal: .proposal
			case .commit: .commit
			}
		}
	}

	/// -01 §9.2's `SlimFramedContent`.
	public struct FramedContent: Sendable, Equatable {
		public var groupID: Data
		public var epoch: UInt64
		public var sender: MLS.Sender
		public var authenticatedData: Data
		public var content: Content

		public init(
			groupID: Data, epoch: UInt64, sender: MLS.Sender, authenticatedData: Data,
			content: Content
		) {
			self.groupID = groupID
			self.epoch = epoch
			self.sender = sender
			self.authenticatedData = authenticatedData
			self.content = content
		}
	}

	/// -01 §9.2:
	/// ```
	/// struct {
	///   optional<SignatureOrRef> signature;
	///   select (SlimFramedContent.content_type) {
	///     case commit: MAC confirmation_tag;
	///     case application:
	///     case proposal: struct{};
	///   };
	/// } SlimFramedContentAuthData;
	/// ```
	/// Not `MLSCodable`: the codec needs the content type and the
	/// ``Envelope``; use
	/// ``encode(contentType:in:to:)`` and ``decode(contentType:in:from:)``. It
	/// enforces -01 §9.2's rules that depend on the content type alone: a
	/// signature is present on application and proposal content and uses the
	/// envelope's variant. Whether a commit's signature may be absent depends
	/// on the commit (-01 §9.4), so receiving judges it.
	public struct FramedContentAuthData: Sendable, Equatable {
		/// Absent only on a commit under -01 §9.4's single-signature
		/// construction.
		public var signature: SignatureOrRef?
		/// Present exactly when the content type is `commit`. Encoding a
		/// commit without one throws `MLS.FramingError.confirmationTagMissing`;
		/// on other content it is not written, as in the RFC 9420 profile.
		public var confirmationTag: MLS.ConfirmationTag?

		public init(signature: SignatureOrRef?, confirmationTag: MLS.ConfirmationTag?) {
			self.signature = signature
			self.confirmationTag = confirmationTag
		}

		public func encode(
			contentType: MLS.ContentType, in envelope: Envelope,
			to writer: inout MLS.Writer
		) throws {
			try Self.requireKnown(contentType)
			try Self.requireAllowed(signature, for: contentType, in: envelope)
			try writer.encodeOptional(signature)
			if contentType == .commit {
				guard let confirmationTag else {
					throw MLS.FramingError.confirmationTagMissing
				}
				try writer.encode(confirmationTag)
			}
		}

		public static func decode(
			contentType: MLS.ContentType, in envelope: Envelope,
			from reader: inout MLS.Reader
		) throws -> Self {
			try Self.requireKnown(contentType)
			let signature = try reader.decodeOptional(SignatureOrRef.self)
			try Self.requireAllowed(signature, for: contentType, in: envelope)
			let confirmationTag =
				contentType == .commit
				? try MLS.ConfirmationTag(from: &reader) : nil
			return Self(signature: signature, confirmationTag: confirmationTag)
		}

		private static func requireAllowed(
			_ signature: SignatureOrRef?, for contentType: MLS.ContentType,
			in envelope: Envelope
		) throws {
			if let signature {
				guard signature.signatureType == envelope.requiredSignatureType
				else {
					throw WireRuleError.wrongSignatureType(
						required: envelope.requiredSignatureType)
				}
			} else if contentType != .commit {
				throw WireRuleError.signatureMissing(contentType)
			}
		}

		private static func requireKnown(_ contentType: MLS.ContentType) throws {
			guard [.application, .proposal, .commit].contains(contentType) else {
				throw MLS.WireError.unknownContentType(contentType)
			}
		}
	}

	/// -01 §9.2: `struct { WireFormat wire_format; SlimFramedContent
	/// content; SlimFramedContentAuthData auth; } SlimAuthenticatedContent;`
	/// `wireFormat` is ``Draft01/WireFormat/publicMessage`` (the
	/// ``Envelope/clear`` envelope) or ``Draft01/WireFormat/privateMessage``
	/// (``Envelope/encrypted``); any other value is rejected.
	public struct AuthenticatedContent: Sendable, Equatable {
		public var wireFormat: MLS.WireFormat
		public var content: FramedContent
		public var auth: FramedContentAuthData

		public init(
			wireFormat: MLS.WireFormat, content: FramedContent,
			auth: FramedContentAuthData
		) {
			self.wireFormat = wireFormat
			self.content = content
			self.auth = auth
		}
	}

	/// -01 §9.2's `SlimPublicMessage`: the ``Envelope/clear`` envelope, so
	/// its signature is a `signature_ref`.
	public struct PublicMessage: Sendable, Equatable {
		public var content: FramedContent
		public var auth: FramedContentAuthData
		/// Present exactly when `content.sender` is a member.
		public var membershipTag: MLS.MembershipTag?

		public init(
			content: FramedContent, auth: FramedContentAuthData,
			membershipTag: MLS.MembershipTag?
		) {
			self.content = content
			self.auth = auth
			self.membershipTag = membershipTag
		}
	}

	/// -01 §9.2's `SlimPrivateMessageContent`: the ``Envelope/encrypted``
	/// envelope, so its signature is an inline `signature`. Not
	/// `MLSCodable`: decoding needs the outer `content_type`, and the padding
	/// runs to the end of the plaintext. The outer `SlimPrivateMessage` is
	/// field-for-field RFC 9420's, so it is `MLS.PrivateMessage`.
	public struct PrivateMessageContent: Sendable, Equatable {
		public var content: Content
		public var auth: FramedContentAuthData

		public init(content: Content, auth: FramedContentAuthData) {
			self.content = content
			self.auth = auth
		}

		public func encode(paddingLength: Int) throws -> Data {
			var writer = MLS.Writer()
			try content.encodeBody(to: &writer)
			try auth.encode(
				contentType: content.contentType, in: .encrypted, to: &writer)
			return MLS.Framing.padded(
				writer.data, toLength: writer.count + paddingLength)
		}

		/// Rejects non-zero padding with `MLS.FramingError.paddingNotZero`.
		public static func decode(_ plaintext: Data, contentType: MLS.ContentType) throws
			-> Self
		{
			var reader = MLS.Reader(plaintext)
			let content = try Content.decodeBody(
				contentType: contentType, from: &reader)
			let auth = try FramedContentAuthData.decode(
				contentType: contentType, in: .encrypted, from: &reader)
			guard try reader.readBytes(reader.bytesRemaining).allSatisfy({ $0 == 0 })
			else {
				throw MLS.FramingError.paddingNotZero
			}
			return Self(content: content, auth: auth)
		}
	}
}

extension MLS.Slim.FramedContent {
	/// The parts of -01 §9.2's `SlimFramedContentTBS`, for signing,
	/// `SlimAuthenticatedContentTBM` (`toBeMACed(encodedAuthData:)` with
	/// ``MLS/Slim/FramedContentAuthData/encode(contentType:in:to:)``'s
	/// bytes) and the transcript hash. `groupContext` is included only when
	/// `sender` binds it.
	public func signedContent(
		wireFormat: MLS.WireFormat, groupContext: MLS.GroupContext
	) throws -> MLS.Framing.SignedContent {
		MLS.Framing.SignedContent(
			protocolVersion: .mls10,
			wireFormat: wireFormat,
			encodedContent: try mlsEncoded(),
			encodedGroupContext: sender.bindsGroupContext
				? try groupContext.mlsEncoded() : nil)
	}
}

extension MLS.Slim.AuthenticatedContent {
	/// -01 §9.2's `SlimConfirmedTranscriptHashInput`: `wire_format` and
	/// `content` only. Unlike RFC 9420's, it carries no signature.
	public func confirmedTranscriptHashInput() throws -> Data {
		try MLS.Framing.SignedContent(
			protocolVersion: .mls10,
			wireFormat: wireFormat,
			encodedContent: try content.mlsEncoded(),
			encodedGroupContext: nil
		).confirmedTranscriptHashInput(encodedSignature: Data())
	}

	/// `RefHash(Draft01.RefHashLabel.proposal, Encode(self))`. This package's
	/// reading, not the draft's (see ``MLS/Slim/Draft01/RefHashLabel/proposal``).
	public func proposalRef(_ provider: any MLS.CipherSuiteProvider) throws
		-> MLS.HashReference
	{
		try MLS.HashReference.compute(
			provider,
			label: MLS.Slim.Draft01.RefHashLabel.proposal,
			value: try mlsEncoded())
	}
}

extension MLS.Slim.Proposal: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		if case .custom(let type, _) = self {
			let raw = type.rawValue
			guard raw != 0, MLS.KnownProposalType(rawValue: raw) == nil else {
				throw MLS.WireError.unknownProposalType(raw)
			}
		}
		try writer.encode(proposalType)
		switch self {
		case .add(let keyPackage): try writer.encode(keyPackage)
		case .update(let leafNode): try writer.encode(leafNode)
		case .remove(let leafIndex): try writer.encode(leafIndex)
		case .preSharedKey(let psk): try writer.encode(psk)
		case .reInit(let reInit): try writer.encode(reInit)
		case .externalInit(let externalInit): try writer.encode(externalInit)
		case .groupContextExtensions(let extensions):
			try writer.encodeExtensionList(extensions)
		case .appDataUpdate(let update): try writer.encode(update)
		case .custom(_, let body): try writer.writeOpaque(body)
		}
	}

	public init(from reader: inout MLS.Reader) throws {
		switch try MLS.ProposalType(from: &reader) {
		case .known(.add): self = .add(try reader.decode())
		case .known(.update): self = .update(try reader.decode())
		case .known(.remove): self = .remove(try reader.decode())
		case .known(.preSharedKey): self = .preSharedKey(try reader.decode())
		case .known(.reInit): self = .reInit(try reader.decode())
		case .known(.externalInit): self = .externalInit(try reader.decode())
		case .known(.groupContextExtensions):
			self = .groupContextExtensions(try reader.decodeExtensionList())
		case .known(.appDataUpdate): self = .appDataUpdate(try reader.decode())
		case .unknown(0): throw MLS.WireError.unknownProposalType(0)
		case let type: self = .custom(type: type, body: Data(try reader.readOpaque()))
		}
	}
}

extension MLS.Slim.ProposalOrRef: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		switch self {
		case .proposal(let proposal):
			writer.writeUInt8(1)
			try writer.encode(proposal)
		case .reference(let ref):
			writer.writeUInt8(2)
			try writer.encode(ref)
		}
	}

	public init(from reader: inout MLS.Reader) throws {
		switch try reader.readUInt8() {
		case 1: self = .proposal(try reader.decode())
		case 2: self = .reference(try reader.decode())
		case let other: throw MLS.WireError.unknownProposalOrRefType(other)
		}
	}
}

extension MLS.Slim.UpdatePathNode: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encode(encryptionKeyRef)
		try writer.encodeVector(encryptedPathSecretRefs)
	}

	public init(from reader: inout MLS.Reader) throws {
		encryptionKeyRef = try reader.decode()
		encryptedPathSecretRefs = try reader.decodeVector()
	}
}

extension MLS.Slim.UpdatePath: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encode(leafNode)
		try writer.encodeVector(nodes)
	}

	public init(from reader: inout MLS.Reader) throws {
		leafNode = try reader.decode()
		nodes = try reader.decodeVector()
	}
}

extension MLS.Slim.Commit: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encodeVector(proposals)
		try writer.encodeOptional(path)
	}

	public init(from reader: inout MLS.Reader) throws {
		proposals = try reader.decodeVector()
		path = try reader.decodeOptional()
	}
}

extension MLS.Slim.Content {
	fileprivate func encodeBody(to writer: inout MLS.Writer) throws {
		switch self {
		case .application(let data): try writer.writeOpaque(data)
		case .proposal(let proposal): try writer.encode(proposal)
		case .commit(let commit): try writer.encode(commit)
		}
	}

	fileprivate static func decodeBody(
		contentType: MLS.ContentType, from reader: inout MLS.Reader
	) throws -> Self {
		switch contentType {
		case .application: .application(Data(try reader.readOpaque()))
		case .proposal: .proposal(try reader.decode())
		case .commit: .commit(try reader.decode())
		default: throw MLS.WireError.unknownContentType(contentType)
		}
	}
}

extension MLS.Slim.Content: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encode(contentType)
		try encodeBody(to: &writer)
	}

	public init(from reader: inout MLS.Reader) throws {
		let contentType = try MLS.ContentType(from: &reader)
		self = try Self.decodeBody(contentType: contentType, from: &reader)
	}
}

extension MLS.Slim.FramedContent: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.writeOpaque(groupID)
		writer.writeUInt64(epoch)
		try writer.encode(sender)
		try writer.writeOpaque(authenticatedData)
		try writer.encode(content)
	}

	public init(from reader: inout MLS.Reader) throws {
		groupID = Data(try reader.readOpaque())
		epoch = try reader.readUInt64()
		sender = try reader.decode()
		authenticatedData = Data(try reader.readOpaque())
		content = try reader.decode()
	}
}

extension MLS.Slim.AuthenticatedContent: MLSCodable {
	private static func envelope(for wireFormat: MLS.WireFormat) throws -> MLS.Slim.Envelope {
		switch wireFormat {
		case MLS.Slim.Draft01.WireFormat.publicMessage: .clear
		case MLS.Slim.Draft01.WireFormat.privateMessage: .encrypted
		default: throw MLS.WireError.unknownWireFormat(wireFormat)
		}
	}

	public func encode(to writer: inout MLS.Writer) throws {
		let envelope = try Self.envelope(for: wireFormat)
		try writer.encode(wireFormat)
		try writer.encode(content)
		try auth.encode(
			contentType: content.content.contentType, in: envelope, to: &writer)
	}

	public init(from reader: inout MLS.Reader) throws {
		wireFormat = try MLS.WireFormat(from: &reader)
		let envelope = try Self.envelope(for: wireFormat)
		content = try reader.decode()
		auth = try MLS.Slim.FramedContentAuthData.decode(
			contentType: content.content.contentType, in: envelope, from: &reader)
	}
}

extension MLS.Slim.PublicMessage: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encode(content)
		try auth.encode(
			contentType: content.content.contentType, in: .clear, to: &writer)
		if content.sender.carriesMembershipTag {
			guard let membershipTag else {
				throw MLS.FramingError.membershipTagMissing
			}
			try writer.encode(membershipTag)
		}
	}

	public init(from reader: inout MLS.Reader) throws {
		content = try reader.decode()
		auth = try MLS.Slim.FramedContentAuthData.decode(
			contentType: content.content.contentType, in: .clear, from: &reader)
		membershipTag =
			content.sender.carriesMembershipTag
			? try MLS.MembershipTag(from: &reader) : nil
	}
}
