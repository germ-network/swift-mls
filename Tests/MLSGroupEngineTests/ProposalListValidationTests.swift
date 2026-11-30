import MLSCodec
import MLSGroupEngine
import MLSTreeMath
import MLSVocabulary
import Testing

/// RFC 9420 §12.2 list rules and §12.1 per-proposal checks over a profile
/// that is not RFC 9420.
@Suite struct ProposalListValidationTests {
	@Test(.disabled("pending implementation"))
	func rosterCoversEveryNonBlankLeaf() throws {}

	@Test(.disabled("pending implementation"))
	func addIsValidatedByTheProfileAgainstTheRosterAndTime() throws {}

	@Test(.disabled("pending implementation"))
	func updateVerifiesSignatureBoundToSenderLeaf() throws {}

	@Test(.disabled("pending implementation"))
	func updateRunsLeafPolicyAgainstReplacedLeaf() throws {}

	@Test(.disabled("pending implementation"))
	func updateChecksRunInOrder() throws {}

	@Test(.disabled("pending implementation"))
	func removeOfCommitterIsReportedBeforeBlankLeaf() throws {}

	@Test(.disabled("pending implementation"))
	func rejectsUpdateFromNonMemberSender() throws {}

	@Test(.disabled("pending implementation"))
	func rejectsUpdateByCommitter() throws {}

	@Test(.disabled("pending implementation"))
	func rejectsRemoveOfCommitter() throws {}

	@Test(.disabled("pending implementation"))
	func rejectsRemoveOfNonMember() throws {}

	@Test(.disabled("pending implementation"))
	func rejectsTwoProposalsForOneLeaf() throws {}

	@Test(.disabled("pending implementation"))
	func rejectsPskWithWrongNonceLength() throws {}

	@Test(.disabled("pending implementation"))
	func rejectsRepeatedPsk() throws {}

	@Test(.disabled("pending implementation"))
	func rejectsSecondGroupContextExtensions() throws {}

	@Test(.disabled("pending implementation"))
	func rejectsExternalInit() throws {}

	@Test(.disabled("pending implementation"))
	func customTreeEditTypeMustBeSupportedByRemainingMembers() throws {}

	@Test(.disabled("pending implementation"))
	func requiredCapabilitiesBindExistingMembersOnlyWithGroupContextExtensions() throws {}

	@Test(.disabled("pending implementation"))
	func returnsOldAndNewViewPerUpdate() throws {}

	@Test(.disabled("pending implementation"))
	func updatedViewComesFromTheProposedLeaf() throws {}
}
