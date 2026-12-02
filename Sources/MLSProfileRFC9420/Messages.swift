import Foundation
import MLSCodec
import MLSFraming
import MLSGroupEngine

extension MLS.RFC9420 {
	/// `struct { select(...){ case application: opaque application_data<V>;
	/// case proposal: Proposal proposal; case commit: Commit commit; };
	/// FramedContentAuthData auth; opaque padding[length_of_padding]; }
	/// PrivateMessageContent;`
	///
	/// Unlike `FramedContent.content`, the body here carries no leading
	/// `ContentType` — it's already known from the outer, unencrypted
	/// `PrivateMessage.content_type`, so `content`/`auth` here decode via
	/// `Content.decodeBody`/`FramedContentAuthData.decodeRequiringSignature`
	/// rather than `Content`'s own tagged codec.
	public struct PrivateMessageContent: Sendable, Equatable {
		public var content: Content
		public var auth: MLS.FramedContentAuthData

		public init(content: Content, auth: MLS.FramedContentAuthData) {
			self.content = content
			self.auth = auth
		}

		/// `paddingLength` is extra zero bytes appended beyond this
		/// structure's own (content + auth) encoding — not a target length
		/// against some other structure's size. An earlier version computed
		/// the target from `FramedContent`'s encoded length, a different
		/// structure carrying fields (`group_id`, `authenticated_data`) this
		/// one doesn't, which could silently produce zero padding or force
		/// far more than requested.
		public func encode(paddingLength: Int) throws -> Data {
			var writer = MLS.Writer()
			try content.encodeBody(to: &writer)
			try auth.encodeRequiringSignature(
				contentType: content.contentType, to: &writer)
			return MLS.Framing.padded(
				Data(writer.bytes), toLength: writer.bytes.count + paddingLength)
		}

		public static func decode(_ plaintext: Data, contentType: MLS.ContentType) throws
			-> Self
		{
			try MLS.GroupEngine.decodePadded(plaintext) {
				try decodeBody(from: &$0, contentType: contentType)
			}
		}

		static func decodeBody(
			from reader: inout MLS.Reader, contentType: MLS.ContentType
		) throws -> Self {
			let content = try Content.decodeBody(
				contentType: contentType, from: &reader)
			let auth = try MLS.FramedContentAuthData.decodeRequiringSignature(
				contentType: contentType, from: &reader)
			return Self(content: content, auth: auth)
		}
	}

	/// `struct { FramedContent content; FramedContentAuthData auth;
	/// select(...){ case member: MAC membership_tag; ... }; } PublicMessage;`
	public struct PublicMessage: Sendable, Equatable {
		public var content: FramedContent
		public var auth: MLS.FramedContentAuthData
		public var membershipTag: MLS.MembershipTag?

		public init(
			content: FramedContent, auth: MLS.FramedContentAuthData,
			membershipTag: MLS.MembershipTag?
		) {
			self.content = content
			self.auth = auth
			self.membershipTag = membershipTag
		}
	}

	/// `struct { opaque group_id<V>; uint64 epoch; ContentType
	/// content_type; opaque authenticated_data<V>; opaque
	/// encrypted_sender_data<V>; opaque ciphertext<V>; } PrivateMessage;`
	public struct PrivateMessage: Sendable, Equatable, MLSCodable {
		public var groupID: Data
		public var epoch: UInt64
		public var contentType: MLS.ContentType
		public var authenticatedData: Data
		public var encryptedSenderData: Data
		public var ciphertext: Data

		public init(
			groupID: Data, epoch: UInt64, contentType: MLS.ContentType,
			authenticatedData: Data,
			encryptedSenderData: Data, ciphertext: Data
		) {
			self.groupID = groupID
			self.epoch = epoch
			self.contentType = contentType
			self.authenticatedData = authenticatedData
			self.encryptedSenderData = encryptedSenderData
			self.ciphertext = ciphertext
		}

		init(_ envelope: MLS.GroupEngine.PrivateEnvelope) {
			self.init(
				groupID: envelope.groupID, epoch: envelope.epoch,
				contentType: envelope.contentType,
				authenticatedData: envelope.authenticatedData,
				encryptedSenderData: envelope.encryptedSenderData,
				ciphertext: envelope.ciphertext)
		}

		public func encode(to writer: inout MLS.Writer) throws {
			try writer.writeOpaque(groupID)
			writer.writeUInt64(epoch)
			try writer.encode(contentType)
			try writer.writeOpaque(authenticatedData)
			try writer.writeOpaque(encryptedSenderData)
			try writer.writeOpaque(ciphertext)
		}

		public init(from reader: inout MLS.Reader) throws {
			groupID = Data(try reader.readOpaque())
			epoch = try reader.readUInt64()
			contentType = try MLS.ContentType(from: &reader)
			authenticatedData = Data(try reader.readOpaque())
			encryptedSenderData = Data(try reader.readOpaque())
			ciphertext = Data(try reader.readOpaque())
		}
	}
}

extension MLS.RFC9420.PublicMessage: MLSEncodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encode(content)
		try auth.encodeRequiringSignature(
			contentType: content.content.contentType, to: &writer)
		if content.sender.carriesMembershipTag {
			guard let membershipTag else { throw MLS.FramingError.membershipTagMissing }
			try writer.encode(membershipTag)
		}
	}
}

extension MLS.RFC9420.PublicMessage: MLSDecodable {
	public init(from reader: inout MLS.Reader) throws {
		content = try MLS.RFC9420.FramedContent(from: &reader)
		auth = try MLS.FramedContentAuthData.decodeRequiringSignature(
			contentType: content.content.contentType, from: &reader)
		membershipTag =
			content.sender.carriesMembershipTag
			? try MLS.MembershipTag(from: &reader) : nil
	}
}

extension MLS.RFC9420 {
	/// RFC 9420 §6's `MLSMessage` payload select, over the five wire
	/// formats §17.2's registry defines. A closed switch — this is the one
	/// place that DOES need to be closed, since it's the only place that
	/// knows the full set of RFC 9420 wire-format payload types. A
	/// profile-pluggable *tag* (`MLS.WireFormat`, an open newtype, per
	/// §17.2's own open registry) plus a closed *dispatcher* per profile
	/// is this codebase's own split, not one the RFC itself argues for.
	public enum Message: Sendable, Equatable {
		case publicMessage(PublicMessage)
		case privateMessage(PrivateMessage)
		case welcome(Welcome)
		case groupInfo(GroupInfo)
		case keyPackage(KeyPackage)

		public var wireFormat: MLS.WireFormat {
			switch self {
			case .publicMessage: .publicMessage
			case .privateMessage: .privateMessage
			case .welcome: .welcome
			case .groupInfo: .groupInfo
			case .keyPackage: .keyPackage
			}
		}
	}
}

extension MLS.RFC9420.Message: MLSEncodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encode(MLS.ProtocolVersion.mls10)
		try writer.encode(wireFormat)
		switch self {
		case .publicMessage(let m): try writer.encode(m)
		case .privateMessage(let m): try writer.encode(m)
		case .welcome(let m): try writer.encode(m)
		case .groupInfo(let m): try writer.encode(m)
		case .keyPackage(let m): try writer.encode(m)
		}
	}
}

extension MLS.RFC9420.Message: MLSDecodable {
	public init(from reader: inout MLS.Reader) throws {
		// This profile only ever emits `mls10`; a message carrying any other
		// version is rejected here rather than silently reinterpreted as
		// mls10 on re-encode — this dispatcher is the one place that
		// validates it, matching RFC 9420 §6's `MLSMessage` struct.
		let version = try MLS.ProtocolVersion(from: &reader)
		guard version == .mls10 else {
			throw MLS.RFC9420.WireError.unsupportedProtocolVersion(version)
		}
		let wireFormat = try MLS.WireFormat(from: &reader)
		switch wireFormat {
		case .publicMessage:
			self = .publicMessage(try MLS.RFC9420.PublicMessage(from: &reader))
		case .privateMessage:
			self = .privateMessage(try MLS.RFC9420.PrivateMessage(from: &reader))
		case .welcome: self = .welcome(try MLS.RFC9420.Welcome(from: &reader))
		case .groupInfo: self = .groupInfo(try MLS.RFC9420.GroupInfo(from: &reader))
		case .keyPackage:
			// RFC 9420 §10: "If a client receives a KeyPackage carried
			// within an MLSMessage object, then it MUST verify that the
			// version field of the KeyPackage has the same value as the
			// version field of the MLSMessage." A KeyPackage carries its
			// own `version` precisely so the two can disagree on the wire;
			// decoding it and never comparing is what the MUST forbids.
			let keyPackage = try MLS.RFC9420.KeyPackage(from: &reader)
			guard keyPackage.version == version else {
				throw MLS.RFC9420.WireError.unsupportedProtocolVersion(
					keyPackage.version)
			}
			self = .keyPackage(keyPackage)
		default: throw MLS.RFC9420.WireError.unknownWireFormat(wireFormat)
		}
	}
}

extension MLS.GroupEngine.PrivateEnvelope {
	init(_ message: MLS.RFC9420.PrivateMessage) {
		self.init(
			groupID: message.groupID, epoch: message.epoch,
			contentType: message.contentType,
			authenticatedData: message.authenticatedData,
			encryptedSenderData: message.encryptedSenderData,
			ciphertext: message.ciphertext)
	}
}
