import Foundation
import MLSCodec
import MLSFraming

extension MLS.Framing {
	/// A single protocol to express the types that have a different variant under SlimMLS
	public protocol Profile {
		associatedtype Proposal: Sendable, Equatable, MLSCodable
		associatedtype Commit: Sendable, Equatable, MLSCodable
	}

	/// The end of RFC 9420 §6's `FramedContent`, a content type and the body
	/// it selects:
	/// ```
	/// ContentType content_type;
	/// select (FramedContent.content_type) {
	///   case application: opaque application_data<V>;
	///   case proposal:    Proposal proposal;
	///   case commit:      Commit commit;
	/// };
	/// ```
	/// `Proposal` and `Commit` are the profile's. Each profile has a typealias
	/// for its version, such as `MLS.RFC9420.Content`.
	///
	/// A private message carries the body without `content_type`; see
	/// `encodeBody(to:)`.
	public enum Content<P: Profile>: Sendable, Equatable {
		case application(Data)
		case proposal(P.Proposal)
		case commit(P.Commit)

		public var contentType: MLS.ContentType {
			switch self {
			case .application: .application
			case .proposal: .proposal
			case .commit: .commit
			}
		}
	}

	/// RFC 9420 §6, with the profile's `Proposal` and `Commit`:
	/// ```
	/// struct {
	///   opaque group_id<V>;
	///   uint64 epoch;
	///   Sender sender;
	///   opaque authenticated_data<V>;
	///   ContentType content_type;
	///   select (FramedContent.content_type) { ... };
	/// } FramedContent;
	/// ```
	/// ``content`` holds both `content_type` and the `select`.
	public struct FramedContent<P: Profile>: Sendable, Equatable {
		public var groupID: Data
		public var epoch: UInt64
		public var sender: MLS.Sender
		public var authenticatedData: Data
		public var content: Content<P>

		public init(
			groupID: Data, epoch: UInt64, sender: MLS.Sender, authenticatedData: Data,
			content: Content<P>
		) {
			self.groupID = groupID
			self.epoch = epoch
			self.sender = sender
			self.authenticatedData = authenticatedData
			self.content = content
		}
	}
}

extension MLS.Framing.Content {
	/// Encodes the body without its `content_type`, intended for
	/// `PrivateMessageContent` (RFC 9420 §6.3.1) and
	/// `SlimPrivateMessageContent` (SlimMLS -01 §9.2).
	///
	/// The type is in the enclosing `PrivateMessage`, outside the encryption.
	package func encodeBody(to writer: inout MLS.Writer) throws {
		switch self {
		case .application(let data): try writer.writeOpaque(data)
		case .proposal(let proposal): try writer.encode(proposal)
		case .commit(let commit): try writer.encode(commit)
		}
	}

	/// Decodes a body written by `encodeBody(to:)`, given the `content_type` from
	/// the enclosing `PrivateMessage`.
	package static func decodeBody(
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

extension MLS.Framing.Content: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encode(contentType)
		try encodeBody(to: &writer)
	}

	public init(from reader: inout MLS.Reader) throws {
		let contentType = try MLS.ContentType(from: &reader)
		self = try Self.decodeBody(contentType: contentType, from: &reader)
	}
}

extension MLS.Framing.FramedContent: MLSCodable {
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
