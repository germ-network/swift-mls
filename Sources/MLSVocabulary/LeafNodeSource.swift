import Foundation
import MLSCodec

extension MLS {
	/// `enum { reserved(0), key_package(1), update(2), commit(3), (255) }
	/// LeafNodeSource;` paired with its `select` payload as one Swift
	/// enum — the tag and its
	/// payload are written back-to-back on the wire with no length prefix
	/// between them, exactly what an enum-with-payload's encode already
	/// does, so there is no separate "select" type the way `Credential`
	/// needed one (that select has three cases with genuinely different
	/// shapes and an unknown-type escape hatch; this one is closed and
	/// every case is a fixed field this package itself defines).
	public enum LeafNodeSource: Sendable, Equatable {
		case keyPackage(MLS.Lifetime)
		case update
		case commit(parentHash: Data)
	}
}

extension MLS.LeafNodeSource: MLSEncodable {
	public func encode(to writer: inout MLS.Writer) throws {
		switch self {
		case .keyPackage(let lifetime):
			writer.writeUInt8(1)
			try writer.encode(lifetime)
		case .update:
			writer.writeUInt8(2)
		case .commit(let parentHash):
			writer.writeUInt8(3)
			try writer.writeOpaque(parentHash)
		}
	}
}

extension MLS.LeafNodeSource: MLSDecodable {
	public init(from reader: inout MLS.Reader) throws {
		switch try reader.readUInt8() {
		case 1: self = .keyPackage(try MLS.Lifetime(from: &reader))
		case 2: self = .update
		case 3: self = .commit(parentHash: Data(try reader.readOpaque()))
		case let other: throw MLS.WireError.unknownLeafNodeSource(other)
		}
	}
}
