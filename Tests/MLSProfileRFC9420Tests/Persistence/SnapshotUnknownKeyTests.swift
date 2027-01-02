import Crypto
import Foundation
import MLSCodec
import MLSCrypto
import MLSVectorSupport
import SecretBytes
import Testing

@testable import MLSProfileRFC9420

@Suite("Snapshot unknown map keys")
struct SnapshotUnknownKeyTests {
	private typealias Group = MLS.RFC9420.Group

	struct MapPath: Sendable, CustomTestStringConvertible {
		let name: String
		let path: [UInt64?]
		var testDescription: String { name }
	}

	static let schemaMaps: [MapPath] = [
		.init(name: "snapshot", path: []),
		.init(name: "core", path: [1]),
		.init(name: "epoch_secrets", path: [1, 3]),
		.init(name: "message secret store", path: [1, 5, nil]),
		.init(name: "secret tree", path: [1, 5, nil, 3]),
		.init(name: "retention", path: [1, 6]),
		.init(name: "membership", path: [2, nil]),
	]

	static let goldenOnlyMaps: [MapPath] = [
		.init(name: "received chain", path: [1, 5, nil, 4, nil]),
		.init(name: "skipped key", path: [1, 5, nil, 4, nil, 2, nil]),
		.init(name: "exporter tree", path: [1, 8]),
		.init(name: "pending update entry", path: [2, nil] + [1, nil]),
		.init(name: "own send", path: [2, nil] + [2]),
		.init(name: "own send chain", path: [2, nil] + [2, 0]),
	]

	static let integerKeyedMaps: [MapPath] = [
		.init(name: "resumption_psks", path: [1, 4]),
		.init(name: "signature_keys", path: [1, 5, nil, 2]),
	]

	/// `{23: 0}`, `{-1: 0}` and `{"x": 0}`: each sorts after every schema key.
	private static let unknownInteger: [UInt8] = [0x17, 0x00]
	private static let unknownNegative: [UInt8] = [0x20, 0x00]
	private static let unknownText: [UInt8] = [0x61, 0x78, 0x00]

	private static func plaintext(_ archive: SecretArchive) throws -> Data {
		let key = Data(repeating: 0x6B, count: 32)
		let sealed = try archive.seal(with: try SecretBytes(bytes: key), aad: Data())
		return try ChaChaPoly.open(
			ChaChaPoly.SealedBox(combined: sealed), using: SymmetricKey(data: key))
	}

	private static func golden() throws -> Data {
		try #require(Data(hexString: SnapshotGoldenTests.goldenHex))
	}

	private struct Release: Decodable {
		struct Snapshot: Decodable { let snapshot: HexData }
		let snapshots: [Snapshot]
	}

	private static func restorable() throws -> (Data, any MLS.CipherSuiteProvider) {
		let release: Release = try VectorFile.load("swift-mls-snapshots-v0.2.0")
		return (
			try #require(release.snapshots.first).snapshot.bytes,
			SelfInteropTests.provider
		)
	}

	private static func decode(_ bytes: Data) throws -> Group.Snapshot {
		try SecretArchive(decodingPlaintext: bytes).decode(Group.Snapshot.self)
	}

	@Test(
		"decoding the pinned bytes rejects an unknown integer key",
		arguments: schemaMaps + goldenOnlyMaps)
	func goldenRejectsUnknownKey(map: MapPath) throws {
		let bytes = try CborMapSplice.appending(
			Self.unknownInteger, toMapAt: map.path, of: try Self.golden())
		#expect(throws: (any Error).self) { try Self.decode(bytes) }
	}

	@Test(
		"decoding the pinned bytes rejects a non-uint key in an integer-keyed map",
		arguments: integerKeyedMaps, [unknownNegative, unknownText])
	func goldenRejectsStrayKey(map: MapPath, entry: [UInt8]) throws {
		let bytes = try CborMapSplice.appending(
			entry, toMapAt: map.path, of: try Self.golden())
		#expect(throws: (any Error).self) { try Self.decode(bytes) }
	}

	@Test("restore rejects an unknown integer key", arguments: schemaMaps)
	func restoreRejectsUnknownKey(map: MapPath) throws {
		let (valid, provider) = try Self.restorable()
		_ = try Group.restore(from: SecretArchive(decodingPlaintext: valid), provider)
		let bytes = try CborMapSplice.appending(
			Self.unknownInteger, toMapAt: map.path, of: valid)
		#expect(throws: (any Error).self) {
			try Group.restore(from: SecretArchive(decodingPlaintext: bytes), provider)
		}
	}

	@Test("bytes that restore re-archive to themselves", arguments: schemaMaps)
	func restoredBytesAreCanonical(map: MapPath) throws {
		let (valid, provider) = try Self.restorable()
		let bytes = try CborMapSplice.appending(
			Self.unknownInteger, toMapAt: map.path, of: valid)
		guard
			let group = try? Group.restore(
				from: SecretArchive(decodingPlaintext: bytes), provider)
		else { return }
		let again = try Self.plaintext(try group.archive())
		#expect(again == bytes)
		#expect(again != valid, "the unknown key was dropped")
	}
}
