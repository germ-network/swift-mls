import Testing

@testable import MLSProfileSlim

@Suite("Saving a received commit")
struct CommitArchiveTests {
	@Test("a held commit survives a restart and advances the epoch", .disabled("skeleton"))
	func aHeldCommitSurvivesARestartAndAdvancesTheEpoch() throws {}

	@Test(
		"a pending commit survives a restart and applies to the same group archive",
		.disabled("skeleton"))
	func aPendingCommitSurvivesARestartAndAppliesToTheSameGroupArchive() throws {}

	@Test(
		"a pending commit applying this member's own Update survives a restart",
		.disabled("skeleton"))
	func aPendingCommitApplyingThisMembersOwnUpdateSurvivesARestart() throws {}

	@Test("a pending commit with an external PSK survives a restart", .disabled("skeleton"))
	func aPendingCommitWithAnExternalPSKSurvivesARestart() throws {}

	@Test(
		"an archived commit without its PSK is unresolved and loads again",
		.disabled("skeleton"))
	func anArchivedCommitWithoutItsPSKIsUnresolvedAndLoadsAgain() throws {}

	@Test("a pending commit removing this member loads with the removal", .disabled("skeleton"))
	func aPendingCommitRemovingThisMemberLoadsWithTheRemoval() throws {}

	@Test("a pending commit loads after an added KeyPackage expires", .disabled("skeleton"))
	func aPendingCommitLoadsAfterAnAddedKeyPackageExpires() throws {}

	@Test("a commit archive is refused once another commit has applied", .disabled("skeleton"))
	func aCommitArchiveIsRefusedOnceAnotherCommitHasApplied() throws {}

	@Test("a rejected commit has no archive", .disabled("skeleton"))
	func aRejectedCommitHasNoArchive() throws {}

	@Test(
		"archiving a loaded pending or unresolved commit gives the same bytes",
		.disabled("skeleton"))
	func archivingALoadedPendingOrUnresolvedCommitGivesTheSameBytes() throws {}

	@Test(
		"lowering retention before loading a resumption PSK commit rejects it",
		.disabled("skeleton"))
	func loweringRetentionBeforeLoadingAResumptionPSKCommitRejectsIt() throws {}

	@Test("a commit archive whose sender is not a member is refused", .disabled("skeleton"))
	func aCommitArchiveWhoseSenderIsNotAMemberIsRefused() throws {}

	@Test(
		"a commit archive whose sender is a local membership is refused",
		.disabled("skeleton"))
	func aCommitArchiveWhoseSenderIsALocalMembershipIsRefused() throws {}

	@Test("altered content fails the signature check", .disabled("skeleton"))
	func alteredContentFailsTheSignatureCheck() throws {}

	@Test(
		"a commit from another state of the group fails the signature check",
		.disabled("skeleton"))
	func aCommitFromAnotherStateOfTheGroupFailsTheSignatureCheck() throws {}

	@Test("an unknown format is refused", .disabled("skeleton"))
	func anUnknownFormatIsRefused() throws {}

	@Test(
		"each loader refuses the other archives as an unsupported format",
		.disabled("skeleton"))
	func eachLoaderRefusesTheOtherArchivesAsAnUnsupportedFormat() throws {}

	@Test("a public pending commit survives a restart", .disabled("skeleton"))
	func aPublicPendingCommitSurvivesARestart() throws {}

	@Test(
		"a public pending commit whose signature is in the carrier survives a restart",
		.disabled("skeleton"))
	func aPublicPendingCommitWhoseSignatureIsInTheCarrierSurvivesARestart() throws {}
}
