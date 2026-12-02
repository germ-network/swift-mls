import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSProfileSlim
import MLSVocabulary
import Testing

@Suite("SlimWelcome (draft-robert-mls-slim-01 §8-§8.3)")
struct WelcomeTests {
	typealias Slim = MLS.Slim

	@Test(
		"encrypted group secrets are the type octet, the arm, then the ciphertext, for each recipient type",
		.disabled("pending implementation"), arguments: Fixture.suites)
	func encryptedGroupSecretsKnownAnswer(suite: MLS.CipherSuite) throws {}

	@Test(
		"an unknown recipient identifier type is rejected",
		.disabled("pending implementation"))
	func unknownRecipientIdentifierTypeRejected() throws {}

	@Test(
		"WelcomeGroupInfo round-trips encrypted and plaintext",
		.disabled("pending implementation"))
	func welcomeGroupInfoRoundTripsEachVariant() throws {}

	@Test(
		"WelcomeGroupInfo is its type octet, then opaque<V> bytes or a clear GroupInfo",
		.disabled("pending implementation"))
	func welcomeGroupInfoKnownAnswer() throws {}

	@Test(
		"a WelcomeGroupInfoType other than 1 or 2 is rejected",
		.disabled("pending implementation"))
	func unknownWelcomeGroupInfoTypeRejected() throws {}

	@Test(
		"a plaintext WelcomeGroupInfo with an inline signature is rejected",
		.disabled("pending implementation"))
	func plaintextGroupInfoRejectsInlineSignature() throws {}

	@Test(
		"a Welcome is suite, secrets, then the group_info presence octet",
		.disabled("pending implementation"))
	func welcomeKnownAnswer() throws {}

	@Test(
		"a Welcome without group_info round-trips, leaf-index recipients included",
		.disabled("pending implementation"))
	func welcomeRoundTripsWithAbsentGroupInfo() throws {}

	@Test(
		"a leaf-index recipient beside an encrypted GroupInfo is rejected on decode and encode",
		.disabled("pending implementation"))
	func leafIndexRecipientRejectedWithEncryptedGroupInfo() throws {}
}
