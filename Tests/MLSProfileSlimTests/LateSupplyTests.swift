import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import Testing

/// A basic-processing receiver becoming update-capable (-01 §9.5, §10.1).
@Suite struct LateSupplyTests {
	@Test(
		"a receiver given a trimmed carrier processes the commit and reports its missing copath keys",
		.disabled("Pending implementation"))
	func trimmedReceiverProcessesAndLacksKeys() throws {}

	@Test(
		"unresolvedEncryptionKeys lists only keys a path commit from this member would encrypt to",
		.disabled("Pending implementation"))
	func unresolvedEncryptionKeysIsCopathOnly() throws {}

	@Test(
		"that receiver's path commit throws UnresolvedReferences naming exactly those keys",
		.disabled("Pending implementation"))
	func trimmedReceiverCannotPathCommit() throws {}

	@Test(
		"after supply the receiver's path commit succeeds and peers process it",
		.disabled("Pending implementation"))
	func supplyMakesReceiverUpdateCapable() throws {}

	@Test(
		"supply ignores keys the current tree does not reference",
		.disabled("Pending implementation"))
	func supplyIgnoresUnreferencedKeys() throws {}

	@Test(
		"supply rejects a key that fails HPKE public key validation",
		.disabled("Pending implementation"))
	func supplyRejectsInvalidKey() throws {}

	@Test(
		"keys for slots no longer in the tree leave the store when an epoch applies",
		.disabled("Pending implementation"))
	func keyStorePrunedOnEpochAdvance() throws {}
}
