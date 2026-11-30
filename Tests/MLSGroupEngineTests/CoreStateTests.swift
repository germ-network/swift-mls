import Foundation
import MLSCodec
import MLSGroupEngine
import MLSVocabulary
import Testing

/// Group-core state over a profile that is not RFC 9420.
@Suite struct CoreStateTests {
	private typealias Projection = SyntheticProjection

	/// Changing the retention policy prunes resumption PSKs at once.
	@Test(.disabled("pending"))
	func retentionChangePrunesResumptionPsks() throws {
		Issue.record("pending")
	}

	/// Below the retention depth, pruning keeps every epoch.
	@Test(.disabled("pending"))
	func pruneSaturatesBelowDepth() throws {
		Issue.record("pending")
	}

	/// The epoch store holds a signature key for exactly the non-blank leaves.
	@Test(.disabled("pending"))
	func epochMessageStateKeysEveryNonBlankLeafBySignatureKey() throws {
		Issue.record("pending")
	}

	/// Installing prunes message secrets to the retention depth.
	@Test(.disabled("pending"))
	func installMessageSecretsPrunesToRetentionDepth() throws {
		Issue.record("pending")
	}

	/// Installing keeps only the installed epoch's exporter tree.
	@Test(.disabled("pending"))
	func installMessageSecretsKeepsOnlyCurrentExporterTree() throws {
		Issue.record("pending")
	}

	/// Building the epoch store throws when a non-blank leaf does not decode.
	@Test(.disabled("pending"))
	func epochMessageStateThrowsWhenALeafDoesNotDecode() throws {
		Issue.record("pending")
	}
}
