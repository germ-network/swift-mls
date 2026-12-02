import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSProfileSlim
import MLSVocabulary
import Testing

@Suite("Slim MLSMessage (draft-robert-mls-slim-01 §11)")
struct MessageTests {
	typealias Slim = MLS.Slim

	@Test(
		"a message starts with mls10 then the slim wire format",
		.disabled("pending implementation"))
	func headerKnownAnswer() throws {}

	@Test(
		"welcome, group info, public and private message round-trip",
		.disabled("pending implementation"))
	func leaflessWireFormatsRoundTrip() throws {}

	@Test(
		"a slim key package message round-trips", .disabled("pending implementation"),
		arguments: Fixture.suites)
	func keyPackageWireFormatRoundTrips(suite: MLS.CipherSuite) throws {}

	@Test(
		"every RFC 9420 wire format is rejected", .disabled("pending implementation"),
		arguments: [UInt16(1), 2, 3, 4, 5])
	func rfc9420WireFormatsRejected(wireFormat: UInt16) throws {}

	@Test("an unknown wire format is rejected", .disabled("pending implementation"))
	func unknownWireFormatRejected() throws {}

	@Test(
		"a protocol version other than mls10 is rejected",
		.disabled("pending implementation"))
	func unsupportedProtocolVersionRejected() throws {}

	@Test(
		"a standalone GroupInfo with an inline signature is rejected",
		.disabled("pending implementation"))
	func standaloneGroupInfoRejectsInlineSignature() throws {}
}
