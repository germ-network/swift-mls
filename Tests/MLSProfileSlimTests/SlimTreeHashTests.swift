import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSTreeKEM
import MLSTreeMath
import Testing

@Suite("Slim tree and parent hashes (draft-robert-mls-slim-01 §5, §5.2)")
struct SlimTreeHashTests {
	typealias Slim = MLS.Slim

	@Test(
		"a node key's slot commitment is its HPKEPublicKeyRef",
		.disabled("pending implementation"), arguments: Fixture.suites)
	func commitmentIsHPKEPublicKeyRef(suite: MLS.CipherSuite) throws {}

	@Test(
		"tree hash over slim leaf encodings and SlimParentNode, known answer",
		.disabled("pending implementation"), arguments: Fixture.suites)
	func treeHashKnownAnswer(suite: MLS.CipherSuite) throws {}

	@Test(
		"parent hash over SlimParentHashInput, known answer",
		.disabled("pending implementation"), arguments: Fixture.suites)
	func parentHashKnownAnswer(suite: MLS.CipherSuite) throws {}

	@Test(
		"a slim tree's parent-hash chain validates, and a changed key ref breaks it",
		.disabled("pending implementation"), arguments: Fixture.suites)
	func parentHashChainValidates(suite: MLS.CipherSuite) throws {}

	@Test(
		"swapping a node's key ref changes the tree hash",
		.disabled("pending implementation"), arguments: Fixture.suites)
	func treeHashCoversKeyRefs(suite: MLS.CipherSuite) throws {}
}
