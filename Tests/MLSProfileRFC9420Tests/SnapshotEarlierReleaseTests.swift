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
		Issue.record("pending")
	}

	@Test(
		"a group restored from an earlier release's snapshot opens messages sealed before it",
		arguments: ["v0.1.0", "v0.2.0"])
	func restoredGroupOpensMessages(release: String) throws {
		let fixture = try Self.load(release)
		#expect(fixture.snapshots.contains { !$0.messages.isEmpty })
		Issue.record("pending")
	}
}
