import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import SecretBytes
import Testing

/// Tampered and malformed SlimWelcomes, mirroring the RFC 9420 profile's
/// hostile-Welcome suite where it applies.
@Suite struct HostileWelcomeTests {
	@Test("an empty joiner secret is rejected", .disabled("contract"))
	func emptyJoinerSecretRejected() throws {}

	@Test("an empty path secret is rejected", .disabled("contract"))
	func emptyPathSecretRejected() throws {}

	@Test("an unresolvable external PSK is rejected", .disabled("contract"))
	func unresolvedPSKRejected() throws {}

	@Test(
		"more than one reinit or branch resumption PSK is rejected as not sole",
		.disabled("contract"))
	func multipleReinitBranchPSKsRejected() throws {}

	@Test(
		"a lone reinit or branch PSK beside an allowed companion is an unsupported usage",
		.disabled("contract"))
	func loneReinitIsUnsupportedUsage() throws {}

	@Test("a Welcome for another cipher suite is rejected", .disabled("contract"))
	func wrongCipherSuiteRejected() throws {}

	@Test("a Welcome with no entry for this joiner is rejected", .disabled("contract"))
	func noMatchingEntryRejected() throws {}

	@Test("a tampered encrypted GroupInfo fails to open", .disabled("contract"))
	func tamperedEncryptedGroupInfoRejected() throws {}

	@Test("a GroupInfo with a bad signature is rejected", .disabled("contract"))
	func badGroupInfoSignatureRejected() throws {}

	@Test(
		"an encrypted GroupInfo carrying a signature_ref is rejected on join",
		.disabled("contract"))
	func encryptedGroupInfoWithSignatureRefRejected() throws {}

	@Test("a blank signer leaf is rejected as blankSignerLeaf", .disabled("contract"))
	func blankSignerRejected() throws {}

	@Test("a GroupInfo without slim_ratchet_tree is rejected", .disabled("contract"))
	func missingRatchetTreeRejected() throws {}

	@Test(
		"a leaf_node_index entry naming another member's leaf finds no secret",
		.disabled("contract"))
	func leafIndexForAnotherLeafRejected() throws {}

	@Test("a wrong confirmation tag is rejected", .disabled("contract"))
	func confirmationTagMismatchRejected() throws {}

	@Test("an epoch at the join limit is rejected", .disabled("contract"))
	func epochLimitRejected() throws {}
}
