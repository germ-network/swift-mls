import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSVocabulary
import Testing

@testable import MLSProfileSlim

@Suite("SlimKeyPackage (draft-robert-mls-slim-01 §7, §7.2)")
struct KeyPackageTests {
	typealias Slim = MLS.Slim

	@Test(
		"OuterKeyPackage and KeyPackage round-trip and re-encode to the same bytes",
		.disabled("pending implementation"), arguments: Fixture.suites)
	func roundTrip(suite: MLS.CipherSuite) throws {}

	@Test(
		"a KeyPackage with trailing bytes or a non-canonical field is rejected",
		.disabled("pending implementation"))
	func nonCanonicalRejected() throws {}

	@Test(
		"duplicate extension types in OuterKeyPackage are rejected",
		.disabled("pending implementation"))
	func outerDuplicateExtensionTypesRejected() throws {}

	@Test(
		"KeyPackageRef is RefHash(\"MLS 1.0 SlimMLS KeyPackage Reference\", Encode(kp)), known answer",
		.disabled("pending implementation"), arguments: Fixture.suites)
	func keyPackageRefKnownAnswer(suite: MLS.CipherSuite) throws {}

	@Test(
		"OuterKeyPackageHash is the unlabelled suite hash of Encode(outer), known answer",
		.disabled("pending implementation"), arguments: Fixture.suites)
	func outerKeyPackageHashKnownAnswer(suite: MLS.CipherSuite) throws {}

	@Test(
		"OuterKeyPackageHash embeds in app_data_dictionary under 0x8001 and round-trips",
		.disabled("pending implementation"))
	func outerKeyPackageHashComponentRoundTrip() throws {}

	@Test(
		"KeyPackageBatchTBS encoding known answer",
		.disabled("pending implementation"))
	func batchTBSKnownAnswer() throws {}

	@Test(
		"the Merkle leaf hash is HashWithLabel(\"SlimKeyPackageLeaf\", Encode(TBS))",
		.disabled("pending implementation"), arguments: Fixture.suites)
	func merkleLeafHashIsLabelledHashOfTBS(suite: MLS.CipherSuite) throws {}

	@Test(
		"a three-package batch: every leaf's proof reconstructs the batch root",
		.disabled("pending implementation"), arguments: Fixture.suites)
	func batchProofsReconstructRoot(suite: MLS.CipherSuite) throws {}
}
