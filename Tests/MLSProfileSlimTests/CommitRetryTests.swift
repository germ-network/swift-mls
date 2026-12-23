import Testing

@testable import MLSProfileSlim

@Suite("Retrying a commit that failed locally")
struct CommitRetryTests {
	@Test(
		"a commit removing this member with an unavailable PSK is pending with the removal",
		.disabled("skeleton"))
	func aCommitRemovingThisMemberWithAnUnavailablePSKIsPendingWithTheRemoval() throws {}

	@Test("two unavailable PSKs are both listed", .disabled("skeleton"))
	func twoUnavailablePSKsAreBothListed() throws {}

	@Test(
		"a commit naming one missing and one stale proposal is rejected",
		.disabled("skeleton"))
	func aCommitNamingOneMissingAndOneStaleProposalIsRejected() throws {}

	@Test(
		"a commit held with a lifetime check validates after an added KeyPackage expires",
		.disabled("skeleton"))
	func aCommitHeldWithALifetimeCheckValidatesAfterAnAddedKeyPackageExpires() throws {}

	@Test(
		"a commit whose proposal is missing names it and processes once it arrives",
		.disabled("skeleton"))
	func aCommitWhoseProposalIsMissingNamesItAndProcessesOnceItArrives() throws {}

	@Test(
		"a commit whose psk closure throws carries the error and processes on retry",
		.disabled("skeleton"))
	func aCommitWhosePskClosureThrowsCarriesTheErrorAndProcessesOnRetry() throws {}

	@Test(
		"a commit whose psk closure returns nil is held and processes on retry",
		.disabled("skeleton"))
	func aCommitWhosePskClosureReturnsNilIsHeldAndProcessesOnRetry() throws {}

	@Test("the original message is refused before and after the retry", .disabled("skeleton"))
	func theOriginalMessageIsRefusedBeforeAndAfterTheRetry() throws {}

	@Test(
		"a held commit with a wrong confirmation tag is rejected on retry",
		.disabled("skeleton"))
	func aHeldCommitWithAWrongConfirmationTagIsRejectedOnRetry() throws {}

	@Test("a commit naming a stale proposal is rejected", .disabled("skeleton"))
	func aCommitNamingAStaleProposalIsRejected() throws {}

	@Test("a commit with an unretained resumption PSK is rejected", .disabled("skeleton"))
	func aCommitWithAnUnretainedResumptionPSKIsRejected() throws {}

	@Test(
		"a commit with an invalid proposal list and an unavailable PSK is rejected",
		.disabled("skeleton"))
	func aCommitWithAnInvalidProposalListAndAnUnavailablePSKIsRejected() throws {}

	@Test("a retry after another commit applied throws wrongEpoch", .disabled("skeleton"))
	func aRetryAfterAnotherCommitAppliedThrowsWrongEpoch() throws {}

	@Test("a retry on another state of the same epoch throws staleBase", .disabled("skeleton"))
	func aRetryOnAnotherStateOfTheSameEpochThrowsStaleBase() throws {}

	@Test("a retry that is still missing something is held again", .disabled("skeleton"))
	func aRetryThatIsStillMissingSomethingIsHeldAgain() throws {}

	@Test("missing objects and a missing proposal are listed together", .disabled("skeleton"))
	func missingObjectsAndAMissingProposalAreListedTogether() throws {}

	@Test("a public commit whose psk closure throws rethrows it", .disabled("skeleton"))
	func aPublicCommitWhosePskClosureThrowsRethrowsIt() throws {}

	@Test("a public commit whose psk closure returns nil throws", .disabled("skeleton"))
	func aPublicCommitWhosePskClosureReturnsNilThrows() throws {}

	@Test(
		"a public commit with missing objects and an unknown proposal throws unknownProposalReference",
		.disabled("skeleton"))
	func aPublicCommitWithMissingObjectsAndAnUnknownProposalThrowsUnknownProposalReference()
		throws
	{}
}
