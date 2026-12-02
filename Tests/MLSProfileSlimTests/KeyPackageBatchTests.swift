import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSGroupEngine
import MLSProfileSlim
import MLSVocabulary
import Testing

/// SlimKeyPackage batch creation (-01 §7.3 steps 1-6).
@Suite struct KeyPackageBatchTests {
	@Test(
		"Every package of a batch resolves from its carrier and validates",
		arguments: Fixture.suites, [1, 2, 3, 5])
	func batchRoundTrip(suite: MLS.CipherSuite, size: Int) throws {
		Issue.record("pending implementation")
	}

	@Test("Every package in a batch references the one batch signature")
	func batchSharesOneSignatureReference() throws {
		Issue.record("pending implementation")
	}

	@Test("The carrier holds exactly the keys, credential and signature the batch references")
	func carrierHoldsExactlyTheReferencedObjects() throws {
		Issue.record("pending implementation")
	}

	@Test("Each leaf's app_data_dictionary holds the hash of its own outer package")
	func leafCarriesItsOuterKeyPackageHash() throws {
		Issue.record("pending implementation")
	}

	@Test("A caller's app_data_dictionary keeps its components and gains the outer hash")
	func existingAppDataDictionaryIsExtended() throws {
		Issue.record("pending implementation")
	}

	@Test("Each leaf advertises app_data_dictionary in its capabilities")
	func capabilitiesListAppDataDictionary() throws {
		Issue.record("pending implementation")
	}

	@Test("A batch with no entries is rejected")
	func emptyBatchIsRejected() throws {
		Issue.record("pending implementation")
	}

	@Test("The batch is signed once, with the leaf-node role")
	func signIsCalledOnceAsLeafNode() throws {
		Issue.record("pending implementation")
	}
}
