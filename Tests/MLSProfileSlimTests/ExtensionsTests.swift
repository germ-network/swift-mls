import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSProfileSlim
import MLSVocabulary
import Testing

@Suite("slim_mls, slim_ratchet_tree and slim_external_pub (draft-robert-mls-slim-01 §12-§14)")
struct ExtensionsTests {
	typealias Slim = MLS.Slim

	@Test(
		"the slim_mls extension is type 0x000C with an empty body",
		.disabled("pending implementation"))
	func slimMLSExtensionHasEmptyBody() throws {}

	@Test(
		"SlimExternalPub is exactly an opaque<V> HPKEPublicKeyRef",
		.disabled("pending implementation"), arguments: Fixture.suites)
	func externalPubKnownAnswer(suite: MLS.CipherSuite) throws {}

	@Test(
		"a slim ratchet tree of parents and blanks round-trips with node-type octets",
		.disabled("pending implementation"), arguments: Fixture.suites)
	func ratchetTreeParentsAndBlanksRoundTrip(suite: MLS.CipherSuite) throws {}

	@Test(
		"a slim ratchet tree is a vector of presence octet, node type, then node",
		.disabled("pending implementation"), arguments: Fixture.suites)
	func ratchetTreeKnownAnswer(suite: MLS.CipherSuite) throws {}

	@Test(
		"a slim ratchet tree with leaves round-trips", .disabled("pending implementation"),
		arguments: Fixture.suites)
	func ratchetTreeWithLeavesRoundTrip(suite: MLS.CipherSuite) throws {}

	@Test("bytes after the node vector are rejected", .disabled("pending implementation"))
	func ratchetTreeRejectsTrailingBytes() throws {}

	@Test(
		"a node type other than leaf or parent is rejected",
		.disabled("pending implementation"))
	func ratchetTreeRejectsUnknownNodeType() throws {}

	@Test(
		"a node vector past the largest legal tree is rejected",
		.disabled("pending implementation"))
	func ratchetTreeRejectsTooManyNodes() throws {}
}
