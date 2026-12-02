import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import Testing

/// Creating a one-member MLS.Slim group.
@Suite struct GroupCreateTests {
	@Test(
		"a created group is at epoch 0 and its GroupContext carries slim_mls",
		.disabled("Pending implementation"))
	func createdGroupIsEpochZeroWithSlimExtension() throws {}

	@Test(
		"the creator is leaf 0 in the roster with its credential and signature key",
		.disabled("Pending implementation"))
	func createdGroupHoldsOwnLeafAndKey() throws {}

	@Test(
		"create throws slimMLSExtensionRequired for a creator leaf that does not list slim_mls in its capabilities",
		.disabled("Pending implementation"))
	func createRequiresSlimCapability() throws {}

	@Test(
		"create rejects a KeyPackage whose batch signature or proof does not verify",
		.disabled("Pending implementation"))
	func createRejectsUnverifiableKeyPackage() throws {}

	@Test(
		"create throws UnresolvedReferences when the carrier lacks the KeyPackage's objects",
		.disabled("Pending implementation"))
	func createRejectsUnresolvedKeyPackage() throws {}
}
