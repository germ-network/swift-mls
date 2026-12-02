import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSGroupEngine
import MLSProfileSlim
import MLSVocabulary
import Testing

/// MLS.Slim's projection for the shared group engine.
@Suite struct EngineProjectionTests {
	@Test("Every resolved proposal maps to its engine rule set, custom adds and updates too")
	func kindMapsEveryArm() throws {
		Issue.record("pending implementation")
	}

	@Test("A proposal's type is its wire type, custom types included")
	func proposalTypeIsTheWireType() throws {
		Issue.record("pending implementation")
	}

	@Test("A stored record is the slim leaf encoding with its key reference and parent hash")
	func storageRecordIsTheSlimEncoding() throws {
		Issue.record("pending implementation")
	}

	@Test("A stored leaf's view is its resolved view")
	func storageViewIsTheResolvedView() throws {
		Issue.record("pending implementation")
	}

	@Test("verifyLeaf is the leaf's group check: overrides apply to update and commit only")
	func verifyLeafDelegatesToLeafVerification() throws {
		Issue.record("pending implementation")
	}

	@Test("A leaf's encryption key is its resolved HPKE key, or nil")
	func encryptionKeyIsResolvedKeyOrNil() throws {
		Issue.record("pending implementation")
	}

	@Test("validateKeyPackage runs -01 §7.3 processing")
	func validateKeyPackageRunsSlimProcessing() throws {
		Issue.record("pending implementation")
	}
}
