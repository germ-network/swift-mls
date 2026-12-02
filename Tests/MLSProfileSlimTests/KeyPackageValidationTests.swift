import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSGroupEngine
import MLSProfileSlim
import MLSVocabulary
import Testing

/// SlimKeyPackage processing: RFC 9420 §10.1 with -01 §7.3's exceptions, one rejection per rule.
@Suite struct KeyPackageValidationTests {
	@Test("A batch package validates with no outer or per-package leaf signature")
	func validPackageValidatesWithoutOuterOrLeafSignature() throws {
		Issue.record("pending implementation")
	}

	@Test("A leaf without app_data_dictionary is rejected")
	func missingAppDataDictionaryIsRejected() throws {
		Issue.record("pending implementation")
	}

	@Test("An app_data_dictionary without the outer hash component is rejected")
	func missingOuterHashComponentIsRejected() throws {
		Issue.record("pending implementation")
	}

	@Test("A malformed outer hash component is rejected")
	func malformedOuterHashIsRejected() throws {
		Issue.record("pending implementation")
	}

	@Test("A duplicated outer hash component is rejected")
	func duplicateOuterHashIsRejected() throws {
		Issue.record("pending implementation")
	}

	@Test("An outer hash that does not match the outer package is rejected")
	func outerHashMismatchIsRejected() throws {
		Issue.record("pending implementation")
	}

	@Test("Changing the init key reference or the outer extensions alone breaks the outer hash")
	func outerHashCoversEveryOuterField() throws {
		Issue.record("pending implementation")
	}

	@Test("Outer hash components in two app_data_dictionary extensions are rejected")
	func twoAppDataDictionariesAreRejected() throws {
		Issue.record("pending implementation")
	}

	@Test("An app_data_dictionary repeating some other component is malformed")
	func otherRepeatedComponentIsMalformed() throws {
		Issue.record("pending implementation")
	}

	/// Every rule resolution checks before it resolves anything.
	enum FaceFailure: CaseIterable {
		case version, cipherSuite, updateSource, commitSource, initKeyReused
		case missingOuterHash, malformedOuterHash, duplicateOuterHash, outerHashMismatch
		case emptyBatchProof, leafIndexOutOfRange, proofTooShort, leftoverProofEntries
	}

	@Test(
		"A package invalid on its face throws its exact error with no object supplied",
		arguments: FaceFailure.allCases)
	func structureIsCheckedBeforeResolution(_ failure: FaceFailure) throws {
		Issue.record("pending implementation")
	}

	@Test("A wrong-length reference is reported as invalid even when other objects are missing")
	func invalidReferenceOutranksMissingObject() throws {
		Issue.record("pending implementation")
	}

	@Test("A KeyPackage decoded with an update leaf is rejected")
	func updateLeafInKeyPackageIsRejected() throws {
		Issue.record("pending implementation")
	}

	@Test("A KeyPackage with a commit leaf is rejected")
	func commitLeafInKeyPackageIsRejected() throws {
		Issue.record("pending implementation")
	}

	@Test("A batch signature whose reference does not match is never used")
	func substitutedBatchSignatureIsUnresolved() throws {
		Issue.record("pending implementation")
	}

	@Test("A proof that reconstructs another root fails the batch signature")
	func proofForAnotherRootFailsBatchSignature() throws {
		Issue.record("pending implementation")
	}

	@Test("A batch signature that does not verify under the leaf's signature key is rejected")
	func batchSignatureFromAnotherKeyIsRejected() throws {
		Issue.record("pending implementation")
	}

	@Test("A package whose signature key is not supplied is unresolved, not invalid")
	func unresolvedSignatureKeyIsUnresolved() throws {
		Issue.record("pending implementation")
	}

	@Test("A package of another version or cipher suite than the provider fails to resolve")
	func versionAndCipherSuiteMustMatchProvider() throws {
		Issue.record("pending implementation")
	}

	@Test("A resolved package of another version or cipher suite than the group is rejected")
	func versionAndCipherSuiteMustMatchGroup() throws {
		Issue.record("pending implementation")
	}

	@Test("A package whose init key is its leaf key is rejected")
	func initKeyEqualToLeafKeyIsRejected() throws {
		Issue.record("pending implementation")
	}

	@Test("RFC 9420 §7.3 leaf policy applies to the package's leaf")
	func leafPolicyAppliesToKeyPackage() throws {
		Issue.record("pending implementation")
	}

	@Test("A resolved init or leaf HPKE key that is not a valid key is rejected")
	func resolvedKeysAreValidated() throws {
		Issue.record("pending implementation")
	}

	@Test("RFC 9420 KeyPackage bytes fail to decode or are invalid, never unresolved")
	func rfc9420KeyPackageIsRejected() throws {
		Issue.record("pending implementation")
	}
}
