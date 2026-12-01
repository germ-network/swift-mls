import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSGroupEngine
import MLSKeySchedule
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes
import Testing

/// Join adoption over a profile that is not RFC 9420: the rules and ordering
/// the engine owns.
@Suite struct JoiningTests {
	// MARK: Joined-tree validation

	@Test(.disabled("pending"))
	func joinedTreeValidatesEachNodeKeyOnceInOrder() throws {
		// Each given node key gets exactly one validateHpkePublicKey call, in
		// the order given, and no other key is validated.
	}

	@Test(.disabled("pending"))
	func joinedTreeChecksNodeKindsBeforeAnyKey() throws {
		// A node-kind error is thrown before the provider sees any key.
	}

	@Test(.disabled("pending"))
	func joinedTreeChecksKeysBeforeParentHashChain() throws {
		// With an invalid key and a broken parent-hash chain, the provider's
		// key error wins.
	}

	@Test(.disabled("pending"))
	func joinedTreeChecksParentHashBeforeDuplicateKeys() throws {
		// With a broken parent-hash chain and a duplicated encryption key,
		// the parent-hash error wins.
	}

	@Test(.disabled("pending"))
	func joinedTreeChecksDuplicateKeysBeforeTreeHash() throws {
		// With a duplicated encryption key and a mismatched tree hash, the
		// duplicate-key error wins.
	}

	@Test(.disabled("pending"))
	func joinedTreeRejectsDuplicateEncryptionKeys() throws {
		// Two non-blank nodes sharing an encryption key are rejected.
	}

	@Test(.disabled("pending"))
	func joinedTreeRejectsTreeHashMismatch() throws {
		// A structurally valid tree whose hash differs from `treeHash` is
		// rejected with treeHashMismatch.
	}

	// MARK: Tree leaves

	@Test(.disabled("pending"))
	func treeLeavesReturnVerifiedRosterInLeafOrder() throws {
		// One roster entry per given leaf, in order, carrying its leaf
		// index and the presentation of its view.
	}

	@Test(.disabled("pending"))
	func treeLeavesRejectLeafSignedForAnotherPlacement() throws {
		// A leaf whose signature binds another group or leaf index fails
		// with the projection's signature error.
	}

	@Test(.disabled("pending"))
	func treeLeavesCheckSignatureBeforePolicy() throws {
		// A leaf failing both its signature and its policy reports the
		// signature error.
	}

	@Test(.disabled("pending"))
	func treeLeavesJudgePolicyAgainstWholeMembership() throws {
		// A credential type a later leaf does not support fails an earlier
		// leaf: membership capabilities are collected before any leaf is
		// judged.
	}

	@Test(.disabled("pending"))
	func treeLeavesEnforceGroupRequirements() throws {
		// A leaf missing a required capability is rejected with
		// requiredCapabilitiesNotMet.
	}

	@Test(.disabled("pending"))
	func treeLeavesCheckPolicyBeforeSignatureKeyUniqueness() throws {
		// A leaf failing its policy and reusing a signature key reports the
		// policy error.
	}

	@Test(.disabled("pending"))
	func treeLeavesJudgeAsTreeWalkWithoutClock() throws {
		// Leaves of every source, including expired ones, pass: the policy
		// runs in tree-walk context with no current time.
	}

	@Test(.disabled("pending"))
	func treeLeavesRejectDuplicateSignatureKey() throws {
		// The second leaf reusing a signature key is rejected with
		// duplicateSignatureKey naming that leaf.
	}

	// MARK: Adoption

	@Test(.disabled("pending"))
	func joinedCoreCarriesContextAndTree() throws {
		// The core holds exactly the joined context and tree.
	}

	@Test(.disabled("pending"))
	func joinedCoreChainsInterimTranscriptHash() throws {
		// The interim transcript hash derives from the confirmed transcript
		// hash and the confirmation tag.
	}

	@Test(.disabled("pending"))
	func joinedCoreRetainsEpochSecretsAndResumptionPsk() throws {
		// The core retains the epoch's secrets, holds the resumption PSK
		// under exactly the joined epoch, and has that epoch's message state.
	}

	@Test(.disabled("pending"))
	func joinedMembershipHoldsLeafSecretKey() throws {
		// Without a path secret, the membership sits at the joiner's leaf
		// and holds only the leaf secret key, at the leaf's node index.
	}

	@Test(.disabled("pending"))
	func joinInstallsPathSecretKeysIntoMembership() throws {
		// A path secret from the signer installs the common-ancestor keys
		// into the membership alongside the leaf key.
	}

	@Test(.disabled("pending"))
	func joinRejectsMismatchedPathSecretBeforeConfirmationTag() throws {
		// A path secret that does not match the tree is rejected before the
		// confirmation tag is checked, even when the tag is also wrong.
	}

	@Test(.disabled("pending"))
	func joinRejectsConfirmationTagMismatch() throws {
		// A tag that does not match the epoch's confirmation key and the
		// confirmed transcript hash is rejected with confirmationTagMismatch.
	}

	@Test(.disabled("pending"))
	func postJoinCheckSeesJoinedContextAndTree() throws {
		// The check receives exactly the joined context and tree.
	}

	@Test(.disabled("pending"))
	func postJoinCheckFailureRejectsJoin() throws {
		// The check's error propagates and no group is returned.
	}

	@Test(.disabled("pending"))
	func postJoinCheckDoesNotRunOnConfirmationTagMismatch() throws {
		// A tag mismatch is reported without calling the check.
	}
}
