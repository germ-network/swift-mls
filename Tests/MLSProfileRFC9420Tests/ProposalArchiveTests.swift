import Testing

@testable import MLSProfileRFC9420

@Suite("Saving a verified proposal")
struct ProposalArchiveTests {
	@Test(
		"a private proposal survives a restart under the same reference",
		.disabled("skeleton"))
	func aPrivateProposalSurvivesARestartUnderTheSameReference() throws {}

	@Test(
		"an archived commit naming a private proposal processes once both are loaded",
		.disabled("skeleton"))
	func anArchivedCommitNamingAPrivateProposalProcessesOnceBothAreLoaded() throws {}

	@Test(
		"an archived commit without its proposal is unresolved and names it",
		.disabled("skeleton"))
	func anArchivedCommitWithoutItsProposalIsUnresolvedAndNamesIt() throws {}

	@Test("a public proposal survives a restart", .disabled("skeleton"))
	func aPublicProposalSurvivesARestart() throws {}

	@Test("this member's own sent proposal survives a restart", .disabled("skeleton"))
	func thisMembersOwnSentProposalSurvivesARestart() throws {}

	@Test("a proposal archive is refused after the epoch advances", .disabled("skeleton"))
	func aProposalArchiveIsRefusedAfterTheEpochAdvances() throws {}

	@Test("a commit archive is refused as a proposal", .disabled("skeleton"))
	func aCommitArchiveIsRefusedAsAProposal() throws {}

	@Test("a proposal archive is refused as a commit", .disabled("skeleton"))
	func aProposalArchiveIsRefusedAsACommit() throws {}
}
