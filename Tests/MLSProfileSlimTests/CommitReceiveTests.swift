import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import Testing

/// Receiving a commit: authenticity first, then -01 §9.5, and every rejection.
@Suite struct CommitReceiveTests {
	@Test(
		"a receiver applying a peer's public or private commit reaches the committer's context and confirmation tag",
		.disabled("Pending implementation"))
	func receiverReachesCommittersEpoch() throws {}

	@Test(
		"a private commit whose content has no framing signature is rejected with commitSignatureMissing",
		.disabled("Pending implementation"))
	func signatureAbsentPrivateCommitRejected() throws {}

	@Test(
		"a commit whose framing signature does not verify is rejected",
		.disabled("Pending implementation"))
	func badFramingSignatureRejected() throws {}

	@Test(
		"a public commit with a wrong membership tag is rejected without reporting unresolved references",
		.disabled("Pending implementation"))
	func badMembershipTagRejectedBeforeResolution() throws {}

	@Test(
		"a commit for another group or epoch is rejected",
		.disabled("Pending implementation"))
	func wrongEpochOrGroupRejected() throws {}

	@Test(
		"validating a proposal or application message throws notACommit",
		.disabled("Pending implementation"))
	func nonCommitRejected() throws {}

	@Test(
		"a member validating its own private commit throws cannotDecryptOwnMessage",
		.disabled("Pending implementation"))
	func ownPrivateCommitRejected() throws {}

	@Test(
		"a commit from an external or blank-leaf sender is rejected",
		.disabled("Pending implementation"))
	func nonMemberSenderRejected() throws {}

	@Test(
		"a public commit whose signature_ref is not in the carrier throws UnresolvedReferences",
		.disabled("Pending implementation"))
	func unresolvedSignatureRefThrows() throws {}

	@Test(
		"a commit whose path leaf credential, signature key or signature is missing throws UnresolvedReferences",
		.disabled("Pending implementation"))
	func unresolvedPathLeafThrows() throws {}

	@Test(
		"a commit adding a KeyPackage whose objects are missing reports them unresolved",
		.disabled("Pending implementation"))
	func unresolvedAddKeyPackageThrows() throws {}

	@Test(
		"a path commit without this member's ciphertext reports that ciphertext unresolved",
		.disabled("Pending implementation"))
	func unresolvedCiphertextReported() throws {}

	@Test(
		"an unresolved private commit spends its key, names the missing references, and validates from the held message after they arrive",
		.disabled("Pending implementation"))
	func unresolvedPrivateCommitIsRetryable() throws {}

	@Test(
		"a carrier object that does not hash to its reference is not used and leaves the reference unresolved",
		.disabled("Pending implementation"))
	func substitutedCarrierObjectUnresolved() throws {}

	@Test(
		"a path whose derived key does not hash to its reference is rejected",
		.disabled("Pending implementation"))
	func derivedKeyMismatchRejected() throws {}

	@Test(
		"an authentic commit with a wrong confirmation tag is rejected",
		.disabled("Pending implementation"))
	func badConfirmationTagRejected() throws {}

	@Test(
		"an authentic but invalid private commit returns rejected and keeps its generation spent",
		.disabled("Pending implementation"))
	func invalidPrivateCommitKeepsConsumption() throws {}

	@Test(
		"a commit adding a KeyPackage whose leaf does not list slim_mls is rejected with slimMLSExtensionRequired, and committing one throws it",
		.disabled("Pending implementation"))
	func addWithoutSlimCapabilityRejected() throws {}

	@Test(
		"a GroupContextExtensions proposal that drops slim_mls is rejected with slimMLSExtensionRequired at the receiver and throws at the committer",
		.disabled("Pending implementation"))
	func extensionsDroppingSlimRejected() throws {}

	@Test(
		"a commit processes when the carrier omits path HPKE public keys",
		.disabled("Pending implementation"))
	func pathKeysNotRequired() throws {}

	@Test(
		"a member applying its own removal gets membershipRemoved and an unchanged group",
		.disabled("Pending implementation"))
	func removedMemberSeesOwnRemoval() throws {}

	@Test(
		"the group's post-commit check rejects a commit after its confirmation tag verifies, on a fresh receive and on a held retry",
		.disabled("Pending implementation"))
	func postCommitCheckRejects() throws {}

	@Test(
		"applying a pending commit onto a group that moved on throws staleBase",
		.disabled("Pending implementation"))
	func staleBaseOnApply() throws {}

	@Test(
		"after adopting a private commit's returned group, the committer's next handshake message opens at a peer, and one re-sealed from the old group value is rejected as a consumed generation",
		.disabled("Pending implementation"))
	func privateCommitSpendsHandshakeGeneration() throws {}

	@Test(
		"a public commit with a wrong-length reference throws invalid, not unresolved, before its signature_ref is verified, and nothing is spent",
		.disabled("Pending implementation"))
	func invalidReferenceInPublicCommitThrows() throws {}

	@Test(
		"a private commit with a wrong-length reference returns rejected with its generation spent",
		.disabled("Pending implementation"))
	func invalidReferenceInPrivateCommitRejected() throws {}

	@Test(
		"retrying a held message on another epoch or group throws wrongEpoch or wrongGroup, and a held proposal passed as a commit throws notACommit",
		.disabled("Pending implementation"))
	func heldMessageBoundToItsGroupAndEpoch() throws {}

	@Test(
		"a member that only receives commits can hand a joiner every credential, signature key and signature of the current tree, and drops those of removed leaves",
		.disabled("Pending implementation"))
	func receiverKeepsTreeObjects() throws {}
}
