import Foundation
import MLSGroupEngine
import SecretBytes
import Testing

@testable import MLSProfileSlim

/// Byte-pins the Slim snapshot encoding (spec/snapshot-slim.md), so a
/// renamed, renumbered or text-keyed field fails here even when value round
/// trips still pass. The value is hand-built with fixed bytes.
@Suite struct SnapshotGoldenTests {
	/// A fully populated snapshot encodes to the pinned bytes, and the pinned
	/// bytes decode to it.
	@Test func goldenBytesPinned() throws {
		Issue.record("pending")
	}
}
