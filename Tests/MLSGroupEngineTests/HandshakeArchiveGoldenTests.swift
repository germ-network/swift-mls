import Crypto
import Foundation
import MLSCodec
import MLSGroupEngine
import MLSVocabulary
import SecretBytes
import Testing

/// Byte-pins the saved handshake encoding, which is on users' disks: a
/// renumbered key or format fails here even when round trips still pass.
/// The bytes are CBOR: map(n); key 0 → format (uint32, `1a`); key 1 → content
/// (byte string, `43` = 3 bytes); key 2 → validation time (uint8, `18`), omitted
/// when there is none.
@Suite struct HandshakeArchiveGoldenTests {
	typealias Archive = MLS.GroupEngine.HandshakeArchive

	static let content = Data([0xC0, 0x01, 0x02])

	static func plaintext(_ archive: SecretArchive) throws -> Data {
		let key = Data(repeating: 0x6B, count: 32)
		let sealed = try archive.seal(
			with: try SecretBytes(bytes: key), aad: Data())
		return try ChaChaPoly.open(
			ChaChaPoly.SealedBox(combined: sealed), using: SymmetricKey(data: key))
	}

	static func bytes(_ hex: String) -> Data {
		var data = Data()
		var index = hex.startIndex
		while index < hex.endIndex {
			let next = hex.index(index, offsetBy: 2)
			data.append(UInt8(hex[index..<next], radix: 16)!)
			index = next
		}
		return data
	}

	static func hex(_ data: Data) -> String {
		data.map { String(format: "%02x", $0) }.joined()
	}

	@Test(
		"a saved handshake encodes to the pinned bytes and the bytes decode to it",
		arguments: [
			(
				MLS.LifetimeCheck.at(unixSeconds: 50),
				"a3001a0002000101" + "43c0010202" + "1832"
			),
			(MLS.LifetimeCheck.unchecked, "a2001a0002000101" + "43c00102"),
		])
	func goldenBytesPinned(lifetimeCheck: MLS.LifetimeCheck, golden: String) throws {
		let value = try Archive(
			format: 0x2_0001, content: Self.content, lifetimeCheck: lifetimeCheck)
		let bytes = try Self.plaintext(try SecretArchive(encoding: value))
		#expect(Self.hex(bytes) == golden)
		let decoded = try Archive(
			SecretArchive(decodingPlaintext: Self.bytes(golden)), format: 0x2_0001)
		#expect(decoded.encodedContent == Self.content)
		#expect(decoded.lifetimeCheck == lifetimeCheck)
	}

	@Test("another format is refused")
	func anotherFormatIsRefused() throws {
		let archive = try SecretArchive(
			encoding: Archive(
				format: 0x2_0001, content: Self.content, lifetimeCheck: nil))
		#expect(throws: MLS.SnapshotError.unsupportedFormat(0x2_0001)) {
			_ = try Archive(archive, format: 0x2_0002)
		}
	}
}
