import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSGroupEngine
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes
import Testing

/// Commit processing over a profile that is not RFC 9420. Path decap needs
/// real HPKE material, so path commits are covered through the RFC profile's
/// suites; these pin the rules and ordering the engine owns.
@Suite struct CommitProcessingTests {
	// MARK: Update proposals

	/// An Update's key is validated after its signature verifies, so a bad
	/// signature is reported ahead of a bad key.
	@Test func updateKeyIsValidatedAfterSignature() throws {
		Issue.record("pending")
	}

	@Test func updateWithInvalidKeyIsRejected() throws {
		Issue.record("pending")
	}

	/// The key check precedes §7.3 leaf policy, so a bad key is reported ahead
	/// of a policy violation.
	@Test func updateKeyIsValidatedBeforePolicy() throws {
		Issue.record("pending")
	}

	// MARK: Effects

	/// Effects follow §12.3 application order — update, remove, add — so a
	/// leaf a Remove frees and an Add refills replays correctly.
	@Test func effectsFollowUpdateRemoveAddOrder() throws {
		Issue.record("pending")
	}

	@Test func removedLocalMembershipEmitsMembershipRemoved() throws {
		Issue.record("pending")
	}

	// MARK: PSKs

	@Test func resumptionPskResolvesFromRetainedEpoch() throws {
		Issue.record("pending")
	}

	@Test func resumptionPskRejectsNonApplicationUsage() throws {
		Issue.record("pending")
	}

	@Test func resumptionPskRejectsForeignGroup() throws {
		Issue.record("pending")
	}

	// MARK: Keys

	/// §7.5: keys at blanked nodes and on the committer's path are deleted,
	/// and only the member's own path is kept.
	@Test func prunedKeysDropBlankedAndSenderPathNodes() throws {
		Issue.record("pending")
	}

	@Test func pathKeyAlreadyInTreeIsRejected() throws {
		Issue.record("pending")
	}

	@Test func pathKeyRepeatedWithinPathIsRejected() throws {
		Issue.record("pending")
	}

	// MARK: Commits

	/// A pathless commit contributes an all-zero `commit_secret` and advances
	/// to the next epoch once its confirmation tag verifies.
	@Test func pathlessCommitAdvancesEpoch() throws {
		Issue.record("pending")
	}

	/// §12.4: an empty commit requires a path.
	@Test func emptyCommitWithoutPathIsRejected() throws {
		Issue.record("pending")
	}

	@Test func pathlessRemoveIsRejected() throws {
		Issue.record("pending")
	}

	@Test func reInitIsRejected() throws {
		Issue.record("pending")
	}

	@Test func unresolvedPskIsRejected() throws {
		Issue.record("pending")
	}

	@Test func customProposalBodyIsReported() throws {
		Issue.record("pending")
	}

	/// A commit removing every local membership yields a terminal delta whose
	/// effects report only the removals.
	@Test func fullEvictionYieldsTerminalDelta() throws {
		Issue.record("pending")
	}

	@Test func confirmationTagMismatchIsRejected() throws {
		Issue.record("pending")
	}

	@Test func postCommitCheckFailureRejectsCommit() throws {
		Issue.record("pending")
	}

	@Test func postCommitCheckSkippedOnFullEviction() throws {
		Issue.record("pending")
	}

	/// A path's keys are validated after the freshness check, so a reused
	/// key is reported ahead of an invalid one.
	@Test func pathKeyValidationFollowsFreshness() throws {
		Issue.record("pending")
	}

	/// A path's keys are validated before the path is merged, so an invalid
	/// key is reported ahead of a malformed path.
	@Test func pathKeyValidationPrecedesMerge() throws {
		Issue.record("pending")
	}
}
