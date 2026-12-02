import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import Testing

@Suite("SlimLeafNode (draft-robert-mls-slim-01 §5.1)")
struct LeafNodeTests {
	typealias Slim = MLS.Slim

	@Test(
		"each source round-trips and re-encodes to the same bytes",
		.disabled("pending implementation"), arguments: Fixture.suites)
	func roundTripEachSource(suite: MLS.CipherSuite) throws {}

	@Test(
		"encoding known answer: refs, select arm, extensions, SignatureRef, proof",
		.disabled("pending implementation"))
	func encodingKnownAnswer() throws {}

	@Test("an unknown leaf_node_source is rejected", .disabled("pending implementation"))
	func unknownSourceRejected() throws {}

	@Test(
		"an update or commit leaf followed by proof bytes leaves trailing bytes",
		.disabled("pending implementation"))
	func proofOnNonKeyPackageLeafRejected() throws {}

	@Test(
		"a key_package leaf with an absent or truncated proof is rejected",
		.disabled("pending implementation"))
	func keyPackageLeafWithoutProofRejected() throws {}

	@Test("duplicate extension types are rejected", .disabled("pending implementation"))
	func duplicateExtensionTypesRejected() throws {}

	@Test(
		"the init refuses a proof that disagrees with the source",
		.disabled("pending implementation"))
	func initRefusesProofSourceMismatch() throws {}

	@Test(
		"KeyPackageMerkleProof round-trips; its path is a vector of opaque<V>",
		.disabled("pending implementation"))
	func merkleProofRoundTrip() throws {}

	@Test(
		"TBS known answer: key_package omits group binding, update and commit append group_id and leaf_index",
		.disabled("pending implementation"))
	func toBeSignedKnownAnswerPerPlacement() throws {}

	@Test(
		"two leaves differing only in signature and proof have equal TBS bytes",
		.disabled("pending implementation"))
	func toBeSignedIgnoresSignatureAndProof() throws {}

	@Test(
		"a key_package leaf placed in a group encodes no group binding and equals its KeyPackage TBS",
		.disabled("pending implementation"))
	func keyPackageLeafInGroupHasNoBinding() throws {}

	@Test(
		"toBeSigned then init(_:signature:proof:) rebuilds the same leaf",
		.disabled("pending implementation"))
	func leafRebuildsFromItsTBS() throws {}

	@Test(
		"an update or commit leaf placed in a KeyPackage is refused",
		.disabled("pending implementation"))
	func groupSourcedLeafInKeyPackageRefused() throws {}
}
