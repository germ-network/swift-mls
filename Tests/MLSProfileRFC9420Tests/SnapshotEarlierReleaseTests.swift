import Crypto
import Foundation
import MLSCodec
import MLSVectorSupport
import SecretBytes
import Testing

@testable import MLSProfileRFC9420

@Suite("Snapshots written by earlier releases")
struct SnapshotEarlierReleaseTests {
	private struct Release: Decodable {
		struct Snapshot: Decodable {
			struct Message: Decodable {
				let applicationData: HexData
				let message: HexData

				enum CodingKeys: String, CodingKey {
					case applicationData = "application_data"
					case message
				}
			}

			let name: String
			let snapshot: HexData
			let messages: [Message]
		}

		let release: String
		let snapshots: [Snapshot]
	}

	private typealias Group = MLS.RFC9420.Group

	private static func restore(_ snapshot: Release.Snapshot) throws -> Group {
		try Group.restore(
			from: SecretArchive(decodingPlaintext: snapshot.snapshot.bytes),
			SelfInteropTests.provider)
	}

	private static func plaintext(_ archive: SecretArchive) throws -> Data {
		let key = Data(repeating: 0x6B, count: 32)
		let sealed = try archive.seal(with: try SecretBytes(bytes: key), aad: Data())
		return try ChaChaPoly.open(
			ChaChaPoly.SealedBox(combined: sealed), using: SymmetricKey(data: key))
	}

	private static func load(_ release: String) throws -> Release {
		try VectorFile.load("swift-mls-snapshots-\(release)")
	}

	@Test(
		"every snapshot an earlier release wrote restores and re-archives to the same bytes",
		arguments: ["v0.1.0", "v0.2.0"])
	func restoresToSameBytes(release: String) throws {
		let fixture = try Self.load(release)
		#expect(fixture.release == release)
		#expect(fixture.snapshots.count == 7)
		for snapshot in fixture.snapshots {
			let group = try Self.restore(snapshot)
			#expect(
				try Self.plaintext(try group.archive()) == snapshot.snapshot.bytes,
				"\(snapshot.name)")
		}
	}

	@Test(
		"a group restored from an earlier release's snapshot opens messages sealed before it",
		arguments: ["v0.1.0", "v0.2.0"])
	func restoredGroupOpensMessages(release: String) throws {
		let fixture = try Self.load(release)
		var openedCount = 0
		for snapshot in fixture.snapshots {
			var group = try Self.restore(snapshot)
			for sealed in snapshot.messages {
				let opened = try group.unprotect(
					SelfInteropTests.provider,
					message: try MLS.RFC9420.PrivateMessage(
						mlsEncoded: sealed.message.bytes))
				#expect(
					opened.applicationData == sealed.applicationData.bytes,
					"\(snapshot.name)")
				openedCount += 1
			}
		}
		#expect(openedCount == 6)
	}
}
