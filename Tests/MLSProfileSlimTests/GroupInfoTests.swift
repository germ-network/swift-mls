import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSProfileSlim
import MLSVocabulary
import Testing

@Suite("SlimGroupInfo (draft-robert-mls-slim-01 §5.3)")
struct GroupInfoTests {
	typealias Slim = MLS.Slim

	@Test(
		"a GroupInfo round-trips in the envelope its signature variant matches",
		.disabled("pending implementation"), arguments: Fixture.suites)
	func roundTripInEachEnvelope(suite: MLS.CipherSuite) throws {}

	@Test(
		"GroupInfo bytes are context, extensions, tag, signer, then SignatureOrRef",
		.disabled("pending implementation"))
	func encodingKnownAnswer() throws {}

	@Test(
		"SlimGroupInfoTBS is every field except the signature",
		.disabled("pending implementation"))
	func toBeSignedKnownAnswer() throws {}

	@Test("in the clear, an inline signature is rejected", .disabled("pending implementation"))
	func clearEnvelopeRejectsInlineSignature() throws {}

	@Test("inside encryption, a signature_ref is rejected", .disabled("pending implementation"))
	func encryptedEnvelopeRejectsSignatureRef() throws {}

	@Test(
		"encoding refuses a signature variant the envelope forbids",
		.disabled("pending implementation"))
	func encodeRefusesWrongSignatureVariant() throws {}

	@Test(
		"an RFC 9420 ratchet_tree extension is rejected on decode and encode",
		.disabled("pending implementation"))
	func rejectsRFC9420RatchetTreeExtension() throws {}

	@Test(
		"an RFC 9420 external_pub extension is rejected on decode and encode",
		.disabled("pending implementation"))
	func rejectsRFC9420ExternalPubExtension() throws {}

	@Test("duplicate extension types are rejected", .disabled("pending implementation"))
	func duplicateExtensionTypesRejected() throws {}
}
