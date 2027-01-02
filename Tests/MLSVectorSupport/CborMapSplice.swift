import Foundation

/// Adds one entry to a map inside a deterministic CBOR item, leaving every
/// other byte unchanged.
public enum CborMapSplice {
	public enum SpliceError: Error {
		case notAMap
		case noSuchEntry
		case unsupportedHead(UInt8)
	}

	/// `path` names a map by the unsigned keys leading to it; `nil` takes the
	/// first entry. `entry` goes last, so its encoded key must sort after every
	/// key already in the map.
	public static func appending(
		_ entry: [UInt8], toMapAt path: [UInt64?], of item: Data
	) throws -> Data {
		let bytes = [UInt8](item)
		var offset = 0
		for key in path {
			offset = try valueOffset(of: key, inMapAt: offset, bytes)
		}
		let (major, count, body) = try head(at: offset, bytes)
		guard major == 5 else { throw SpliceError.notAMap }
		guard count < 23 else { throw SpliceError.unsupportedHead(bytes[offset]) }
		let end = try itemEnd(at: offset, bytes)
		return Data(
			bytes[..<offset] + [0xA0 | UInt8(count + 1)] + bytes[body..<end] + entry
				+ bytes[end...])
	}

	private static func valueOffset(
		of key: UInt64?, inMapAt offset: Int, _ bytes: [UInt8]
	) throws -> Int {
		var (major, count, cursor) = try head(at: offset, bytes)
		guard major == 5 else { throw SpliceError.notAMap }
		while count > 0 {
			let (keyMajor, value, next) = try head(at: cursor, bytes)
			if keyMajor == 0, key == nil || key == value { return next }
			cursor = try itemEnd(at: try itemEnd(at: cursor, bytes), bytes)
			count -= 1
		}
		throw SpliceError.noSuchEntry
	}

	private static func itemEnd(at offset: Int, _ bytes: [UInt8]) throws -> Int {
		let (major, value, body) = try head(at: offset, bytes)
		switch major {
		case 0, 1: return body
		case 2, 3: return body + Int(value)
		case 4, 5:
			return try (0..<(major == 5 ? 2 * value : value)).reduce(body) {
				cursor, _ in
				try itemEnd(at: cursor, bytes)
			}
		default: throw SpliceError.unsupportedHead(bytes[offset])
		}
	}

	private static func head(
		at offset: Int, _ bytes: [UInt8]
	) throws -> (major: UInt8, value: UInt64, body: Int) {
		let initial = bytes[offset]
		let info = initial & 0x1F
		if info < 24 { return (initial >> 5, UInt64(info), offset + 1) }
		guard info < 28 else { throw SpliceError.unsupportedHead(initial) }
		let width = 1 << Int(info - 24)
		let value = bytes[(offset + 1)..<(offset + 1 + width)].reduce(UInt64(0)) {
			$0 << 8 | UInt64($1)
		}
		return (initial >> 5, value, offset + 1 + width)
	}
}
