import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import Testing

/// Two and three Slim members interoperating through the group API.
@Suite struct SelfInteropTests {
	@Test(
		"a member joined through the join seam has the committer's context, tree and confirmation tag",
		.disabled("Pending implementation"))
	func joinedMemberMatchesGroup() throws {}

	@Test(
		"a join succeeds with HPKE keys missing and reports the missing copath keys",
		.disabled("Pending implementation"))
	func joinWithUnresolvedKeys() throws {}

	@Test(
		"two members: create, add by KeyPackage, then path commits each way",
		.disabled("Pending implementation"))
	func twoMemberAddAndPathCommit() throws {}

	@Test(
		"the committer of an Add can send a path commit next without a fetch",
		.disabled("Pending implementation"))
	func pathCommitAfterAdd() throws {}

	@Test(
		"three members: add, remove and path commits, each processed by all",
		.disabled("Pending implementation"))
	func threeMemberLifecycle() throws {}

	@Test(
		"an external PSK proposal commits and processes at every member",
		.disabled("Pending implementation"))
	func externalPskCommits() throws {}

	@Test(
		"an application (psk_type 3) PSK proposal commits and processes at every member",
		.disabled("Pending implementation"))
	func applicationPskCommits() throws {}

	@Test("a pathless commit processes at every member", .disabled("Pending implementation"))
	func pathlessCommitProcesses() throws {}

	@Test(
		"a signature-key-rotating commit processes and the member's next commit verifies under the new key",
		.disabled("Pending implementation"))
	func signatureKeyRotation() throws {}

	@Test(
		"the two-member lifecycle runs on every test suite",
		.disabled("Pending implementation"))
	func allSuites() throws {}

	@Test(
		"a joiner resolves every credential, signature key and signature in the tree from the committer's tree objects alone",
		.disabled("Pending implementation"))
	func joinerGetsEveryTreeObjectFromCommitter() throws {}

	@Test(
		"a join into a context without slim_mls, or with a joiner leaf that does not list it, throws slimMLSExtensionRequired before any tree or tag check",
		.disabled("Pending implementation"))
	func joinWithoutSlimExtensionRejected() throws {}
}
