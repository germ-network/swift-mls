import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSGroupEngine
import MLSProfileSlim
import MLSVocabulary
import Testing

/// The engine's proposal-list validation over MLS.Slim's projection, with real signed Slim
/// leaves and KeyPackages, case for case with the engine's synthetic suite.
@Suite struct SlimProposalValidationTests {
	@Test("The member roster covers every non-blank leaf")
	func rosterCoversEveryNonBlankLeaf() throws {
		Issue.record("pending implementation")
	}

	@Test("An Add is validated by the profile against the roster and time")
	func addIsValidatedByTheProfileAgainstTheRosterAndTime() throws {
		Issue.record("pending implementation")
	}

	@Test("An Update verifies a signature bound to the sender's leaf")
	func updateVerifiesSignatureBoundToSenderLeaf() throws {
		Issue.record("pending implementation")
	}

	@Test("An Update runs leaf policy against the replaced leaf")
	func updateRunsLeafPolicyAgainstReplacedLeaf() throws {
		Issue.record("pending implementation")
	}

	@Test("Update checks run in order")
	func updateChecksRunInOrder() throws {
		Issue.record("pending implementation")
	}

	@Test("A Remove of the committer is reported before a blank leaf")
	func removeOfCommitterIsReportedBeforeBlankLeaf() throws {
		Issue.record("pending implementation")
	}

	@Test("An Update from a non-member sender is rejected")
	func rejectsUpdateFromNonMemberSender() throws {
		Issue.record("pending implementation")
	}

	@Test("An Update by the committer is rejected")
	func rejectsUpdateByCommitter() throws {
		Issue.record("pending implementation")
	}

	@Test("A Remove of the committer is rejected")
	func rejectsRemoveOfCommitter() throws {
		Issue.record("pending implementation")
	}

	@Test("A Remove of a non-member is rejected")
	func rejectsRemoveOfNonMember() throws {
		Issue.record("pending implementation")
	}

	@Test("Two proposals for one leaf are rejected")
	func rejectsTwoProposalsForOneLeaf() throws {
		Issue.record("pending implementation")
	}

	@Test("A PSK with the wrong nonce length is rejected")
	func rejectsPskWithWrongNonceLength() throws {
		Issue.record("pending implementation")
	}

	@Test("A repeated PSK is rejected")
	func rejectsRepeatedPsk() throws {
		Issue.record("pending implementation")
	}

	@Test("A second GroupContextExtensions is rejected")
	func rejectsSecondGroupContextExtensions() throws {
		Issue.record("pending implementation")
	}

	@Test("ExternalInit in a regular commit is rejected")
	func rejectsExternalInit() throws {
		Issue.record("pending implementation")
	}

	@Test("A custom tree-edit type must be supported by the remaining members")
	func customTreeEditTypeMustBeSupportedByRemainingMembers() throws {
		Issue.record("pending implementation")
	}

	@Test("Required capabilities bind existing members only with GroupContextExtensions")
	func requiredCapabilitiesBindExistingMembersOnlyWithGroupContextExtensions() throws {
		Issue.record("pending implementation")
	}

	@Test("The old and new view are returned per Update")
	func returnsOldAndNewViewPerUpdate() throws {
		Issue.record("pending implementation")
	}

	@Test("The updated view comes from the proposed leaf")
	func updatedViewComesFromTheProposedLeaf() throws {
		Issue.record("pending implementation")
	}
}
