import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import Testing

/// Application messages over the shared private-message mechanism.
@Suite struct ApplicationMessageTests {
	@Test(
		"a protected message unprotects at a peer with its sender, epoch and data",
		.disabled("Pending implementation"))
	func protectUnprotectRoundTrip() throws {}

	@Test(
		"an application message's framing signature is inline",
		.disabled("Pending implementation"))
	func signatureIsInline() throws {}

	@Test(
		"the same message twice is rejected the second time",
		.disabled("Pending implementation"))
	func replayRejected() throws {}

	@Test("a member cannot unprotect its own message", .disabled("Pending implementation"))
	func ownMessageRejected() throws {}

	@Test(
		"a message with a bad framing signature is rejected",
		.disabled("Pending implementation"))
	func badSignatureRejected() throws {}

	@Test(
		"unprotecting a proposal or commit throws wrongContentType",
		.disabled("Pending implementation"))
	func handshakeContentRejected() throws {}

	@Test(
		"a message from a retained previous epoch unprotects",
		.disabled("Pending implementation"))
	func retainedEpochMessage() throws {}
}
