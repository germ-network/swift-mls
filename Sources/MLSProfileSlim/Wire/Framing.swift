import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSGroupEngine
import MLSTreeMath
import MLSVocabulary

extension MLS.Slim: MLS.Framing.Profile {}

extension MLS.Slim {
	/// The `select (content_type)` body of -01 §9.2's `SlimFramedContent`
	/// and `SlimPrivateMessageContent`.
	public typealias Content = MLS.Framing.Content<MLS.Slim>

	/// -01 §9.2's `SlimFramedContent`.
	public typealias FramedContent = MLS.Framing.FramedContent<MLS.Slim>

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
	/// enforces -01 §9.2's rules: a signature is present
	/// (an absent one on a commit is
	/// ``WireRuleError/commitSignatureMissing``) and uses the envelope's
	/// variant.
	public struct FramedContentAuthData: Sendable, Equatable {
		public var signature: SignatureOrRef
		/// Present exactly when the content type is `commit`. Encoding a
		/// commit without one throws `MLS.FramingError.confirmationTagMissing`;
		/// on other content it is not written, as in the RFC 9420 profile.
		public var confirmationTag: MLS.ConfirmationTag?

		public init(signature: SignatureOrRef, confirmationTag: MLS.ConfirmationTag?) {
			self.signature = signature
			self.confirmationTag = confirmationTag
		}

		public func encode(
			contentType: MLS.ContentType, in envelope: Envelope,
			to writer: inout MLS.Writer
		) throws {
			try Self.requireKnown(contentType)
			guard signature.signatureType == envelope.requiredSignatureType else {
				throw WireRuleError.wrongSignatureType(
					required: envelope.requiredSignatureType)
			}
			try writer.encodeOptional(Optional(signature))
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
			guard let signature = try reader.decodeOptional(SignatureOrRef.self) else {
				if contentType == .commit {
					throw WireRuleError.commitSignatureMissing
				}
				throw WireRuleError.signatureMissing(contentType)
			}
			guard signature.signatureType == envelope.requiredSignatureType else {
				throw WireRuleError.wrongSignatureType(
					required: envelope.requiredSignatureType)
			}
			let confirmationTag =
				contentType == .commit
				? try MLS.ConfirmationTag(from: &reader) : nil
			return Self(signature: signature, confirmationTag: confirmationTag)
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
			try MLS.GroupEngine.decodePadded(plaintext) { reader in
				let content = try Content.decodeBody(
					contentType: contentType, from: &reader)
				let auth = try FramedContentAuthData.decode(
					contentType: contentType, in: .encrypted, from: &reader)
				return Self(content: content, auth: auth)
			}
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
