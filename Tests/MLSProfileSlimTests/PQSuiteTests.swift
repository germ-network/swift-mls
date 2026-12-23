import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import Testing

/// `MLS.Slim` under MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65, beyond what the
/// tests over `Fixture.suites` cover.
@Suite("MLS.Slim under MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65")
struct PQSuiteTests {
	typealias Slim = MLS.Slim

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test(
		"a member added by a pathless commit joins from its Welcome, and both members then exchange messages and path commits, with and without a new signature key"
	)
	func lifecycle() throws {
		Issue.record("not written")
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test(
		"a Welcome's tree names every key and signature by reference, and a joiner without the objects gets the missing references"
	)
	func welcomeLeavesAreReferences() throws {
		Issue.record("not written")
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test(
		"a KeyPackage re-encodes identically and its 48-byte references resolve to objects of the suite's sizes"
	)
	func keyPackageReferences() throws {
		Issue.record("not written")
	}

	/// Expected digests come from Python's hashlib, over the RefHash input
	/// assembled by hand.
	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test("references to objects of this suite's sizes match known answers")
	func referenceKnownAnswers() throws {
		Issue.record("not written")
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test(
		"message and carrier sizes: KeyPackage, pathless Add commit, its Welcome, and a path commit with and without a new signature key"
	)
	func messageSizes() throws {
		Issue.record("not written")
	}
}
