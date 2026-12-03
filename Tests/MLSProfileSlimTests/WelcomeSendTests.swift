import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import SecretBytes
import Testing

/// A commit that adds members emits a SlimWelcome (-01 §8–§8.3).
@Suite struct WelcomeSendTests {
	@Test(
		"an encrypted Welcome names each new member by KeyPackageRef and seals a GroupInfo with an inline signature",
		.disabled("contract"), arguments: Fixture.suites)
	func encryptedWelcomeShape(suite: MLS.CipherSuite) throws {}

	@Test(
		"a plaintext Welcome carries a signature_ref GroupInfo whose signature is in the carrier",
		.disabled("contract"))
	func plaintextWelcomeShape() throws {}

	@Test(
		"a leaf_node_index recipient is encrypted to the new leaf's HPKE key under the clear GroupInfo context",
		.disabled("contract"))
	func leafIndexRecipientShape() throws {}

	@Test(
		"an omitted GroupInfo leaves group_info absent and returns the exact GroupInfo for the DS",
		.disabled("contract"))
	func omittedGroupInfoShape() throws {}

	@Test(
		"the Welcome has one entry per Add, in proposal order, including Adds that fill blank leaves",
		.disabled("contract"))
	func oneEntryPerAddInOrder() throws {}

	@Test(
		"GroupSecrets carry the joiner secret, each added leaf's path secret and the PSK ids",
		.disabled("contract"))
	func groupSecretsContents() throws {}

	@Test("the GroupInfo verifies under the committer's new leaf", .disabled("contract"))
	func groupInfoSignatureVerifies() throws {}

	@Test(
		"a missing init key throws UnresolvedReferences naming it",
		.disabled("contract"))
	func missingInitKeyIsUnresolved() throws {}

	@Test("a commit that adds nobody emits no Welcome", .disabled("contract"))
	func noAddsNoWelcome() throws {}
}
