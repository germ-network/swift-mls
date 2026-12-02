import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSGroupEngine
import MLSProfileSlim
import MLSVocabulary
import Testing

/// Resolving slim leaves, KeyPackages and proposals: unresolved stays distinct from
/// invalid (-01 §6).
@Suite struct ResolutionTests {
	@Test(
		"A leaf resolves once its signature key, credential and signature are supplied",
		arguments: Fixture.suites)
	func resolvesLeafWithEveryRequiredObject(suite: MLS.CipherSuite) throws {
		Issue.record("pending implementation")
	}

	@Test("A leaf whose HPKE key is not supplied resolves with no encryption key")
	func encryptionKeyIsOptional() throws {
		Issue.record("pending implementation")
	}

	@Test("UnresolvedReferences names every missing required reference at once")
	func unresolvedListsEveryMissingReference() throws {
		Issue.record("pending implementation")
	}

	@Test("An object whose hash does not match is never used: unresolved, not invalid")
	func substitutedObjectStaysUnresolved() throws {
		Issue.record("pending implementation")
	}

	@Test("A reference of the wrong length is invalid, not unresolved")
	func wrongLengthReferenceIsInvalid() throws {
		Issue.record("pending implementation")
	}

	@Test("A leaf unresolved earlier resolves once the missing objects are added")
	func lateSupplyResolves() throws {
		Issue.record("pending implementation")
	}

	@Test("A KeyPackage resolves without its init key, and carries it when supplied")
	func keyPackageInitKeyIsOptional() throws {
		Issue.record("pending implementation")
	}

	@Test("Each wire proposal maps to its resolved arm, Add and Update objects resolved")
	func proposalArmsResolve() throws {
		Issue.record("pending implementation")
	}

	@Test("A classified custom proposal resolves to an add or update, else stays opaque")
	func customClassifierYieldsAddUpdateOrOpaque() throws {
		Issue.record("pending implementation")
	}

	@Test("A custom proposal at a default type is rejected, whatever the classifier says")
	func customClassifierCannotReshapeDefaultTypes() throws {
		Issue.record("pending implementation")
	}

	@Test("A leaf's view holds its resolved credential, signature key and key reference")
	func viewCarriesResolvedFields() throws {
		Issue.record("pending implementation")
	}
}
