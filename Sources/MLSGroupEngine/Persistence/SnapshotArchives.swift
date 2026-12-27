import Foundation
import MLSCodec
import MLSExtensions
import MLSKeySchedule
import MLSSecretTree
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes

extension MLS.GroupEngine {
	package static func requireLength(_ actual: Int, expected: Int, field: String) throws {
		guard actual == expected else {
			throw MLS.SnapshotError.wrongLength(
				field: field, expected: expected, actual: actual)
		}
	}
}

extension MLS.GroupEngine {
	/// Reads only the top-level `format` (key 0), so restore can dispatch
	/// before committing to a schema (spec/snapshot.md §5). Under §3's
	/// strictly-increasing-keys rule it is always the first map entry.
	package struct FormatProbe: Decodable {
		package var format: UInt64

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case format = 0
		}
	}

	/// Empty by design (spec/snapshot.md §4.5). It only makes a present
	/// config section decodable so restore can reject it.
	package struct SnapshotConfig: Codable, Sendable, Equatable {
		package init() {}
	}
}
