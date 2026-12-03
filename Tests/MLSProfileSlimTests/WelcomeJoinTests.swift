import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import SecretBytes
import Testing

/// Joining from a SlimWelcome (-01 §8; RFC 9420 §12.4.3.1).
@Suite struct WelcomeJoinTests {
	@Test(
		"a member joins from each Welcome presentation and exchanges application messages",
		.disabled("contract"), arguments: Fixture.suites)
	func joinFromEachMode(suite: MLS.CipherSuite) throws {}

	@Test(
		"a Welcome sent without group_info joins once the DS populates it",
		.disabled("contract"))
	func joinAfterDSPopulatesGroupInfo() throws {}

	@Test("a Welcome without group_info is invalid", .disabled("contract"))
	func absentGroupInfoRejected() throws {}

	@Test(
		"a carrier missing the GroupInfo signature and tree objects throws one UnresolvedReferences naming all of them, and a retry joins",
		.disabled("contract"))
	func holdAndRetry() throws {}

	@Test(
		"a basic-processing join succeeds with HPKE keys missing outside the copath, and late keys enable a path commit",
		.disabled("contract"))
	func basicProcessingJoin() throws {}

	@Test(
		"the post-join check sees the joined context and tree, and a throwing check rejects the join",
		.disabled("contract"))
	func postJoinCheckHook() throws {}

	@Test("a package recipient decryptor replaces the default", .disabled("contract"))
	func customRecipientDecryptor() throws {}

	@Test("an external PSK in GroupSecrets is resolved through psk", .disabled("contract"))
	func externalPSKJoin() throws {}
}
