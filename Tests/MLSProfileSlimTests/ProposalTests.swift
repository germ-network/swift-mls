import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import Testing

/// Standalone proposals and commits by reference.
@Suite struct ProposalTests {
	@Test(
		"a received proposal verifies and its ref equals the sender's",
		.disabled("Pending implementation"))
	func proposalVerifiesAndRefMatches() throws {}

	@Test(
		"an Update proposal committed by reference replaces the sender's leaf at every member",
		.disabled("Pending implementation"))
	func updateProposalByReferenceLifecycle() throws {}

	@Test(
		"after an Update by reference, the committer's next path commit needs no fetch",
		.disabled("Pending implementation"))
	func pathCommitAfterUpdateByReference() throws {}

	@Test(
		"proposing an Update, ReInit or ExternalInit directly throws",
		.disabled("Pending implementation"))
	func proposingRejectsUnsendableProposals() throws {}

	@Test(
		"a commit naming a proposal ref absent from verifiedProposals is rejected",
		.disabled("Pending implementation"))
	func unknownReferenceRejected() throws {}

	@Test(
		"a proposal with a bad framing signature is rejected",
		.disabled("Pending implementation"))
	func proposalSignatureRejected() throws {}

	@Test(
		"verifying a commit or application message throws notAProposal",
		.disabled("Pending implementation"))
	func verifyingRejectsNonProposal() throws {}

	@Test(
		"an unresolved private proposal spends its key and verifies from the held message after the objects arrive",
		.disabled("Pending implementation"))
	func unresolvedPrivateProposalIsRetryable() throws {}

	@Test(
		"a custom proposal type round-trips as type and opaque body",
		.disabled("Pending implementation"))
	func customProposalRoundTrips() throws {}

	@Test("proposal type 0 is rejected on decode", .disabled("Pending implementation"))
	func reservedProposalTypeRejected() throws {}

	@Test(
		"a custom proposal whose type has a typed arm, or is 0, fails to encode",
		.disabled("Pending implementation"))
	func customProposalWithTypedTypeFailsToEncode() throws {}

	@Test(
		"a classifier-recognized custom add adds its KeyPackage's leaf",
		.disabled("Pending implementation"))
	func customProposalClassifiedAsAdd() throws {}

	@Test(
		"an unclassified custom proposal is reported in the commit effects",
		.disabled("Pending implementation"))
	func opaqueCustomProposalSurfacesInEffects() throws {}

	@Test(
		"committing or validating with a verified proposal from an earlier epoch or another group throws referencedProposalWrongEpoch or wrongGroup",
		.disabled("Pending implementation"))
	func staleProposalReferenceRejected() throws {}
}
