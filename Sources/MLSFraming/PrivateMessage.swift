import Foundation
import MLSCodec

extension MLS {
	/// `struct { opaque group_id<V>; uint64 epoch; ContentType
	/// content_type; opaque authenticated_data<V>; opaque
	/// encrypted_sender_data<V>; opaque ciphertext<V>; } PrivateMessage;`
	public struct PrivateMessage: Sendable, Equatable, MLSCodable {
		public var groupID: Data
		public var epoch: UInt64
		public var contentType: ContentType
		public var authenticatedData: Data
		public var encryptedSenderData: Data
		public var ciphertext: Data

		public init(
			groupID: Data, epoch: UInt64, contentType: ContentType,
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
			contentType = try ContentType(from: &reader)
			authenticatedData = Data(try reader.readOpaque())
			encryptedSenderData = Data(try reader.readOpaque())
			ciphertext = Data(try reader.readOpaque())
		}
	}
}
