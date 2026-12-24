import Foundation
import MLSCodec
import MLSFraming

/// We make these frames generic to facilitate SlimMLS providing its own
/// `Commit` and `Proposal` types
extension MLS.Framing {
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
	/// `Proposal` and `Commit` are the profile's own types. Each profile names
	/// its version with a typealias, such as `MLS.RFC9420.Content`.
	///
	/// A private message carries the body without `content_type`; see
	/// `encodeBody(to:)`.
	public enum Content<Proposal, Commit>: Sendable, Equatable
	where
		Proposal: Sendable & Equatable & MLSCodable,
		Commit: Sendable & Equatable & MLSCodable
	{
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

	/// RFC 9420 §6, over the profile's own `Proposal` and `Commit`:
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
	public struct FramedContent<Proposal, Commit>: Sendable, Equatable
	where
		Proposal: Sendable & Equatable & MLSCodable,
		Commit: Sendable & Equatable & MLSCodable
	{
		public var groupID: Data
		public var epoch: UInt64
		public var sender: MLS.Sender
		public var authenticatedData: Data
		public var content: Content<Proposal, Commit>

		public init(
			groupID: Data, epoch: UInt64, sender: MLS.Sender, authenticatedData: Data,
			content: Content<Proposal, Commit>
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
