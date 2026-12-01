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

	private static let suite = SwiftCryptoProvider().cipherSuiteProvider(
		for: .curve25519Aes128)!

	private static func key(_ name: String) -> MLS.HpkePublicKey {
		MLS.HpkePublicKey(Data(name.utf8))
	}

	/// Two leaves and a non-blank parent that no leaf's parent-hash chain covers.
	private static func treeWithUncoveredParent(
		parentKey: String = "parent"
	) throws -> MLS.TreeKEM.RatchetTree<TagSlot> {
		var tree = try syntheticTree([syntheticLeaf("a"), syntheticLeaf("b", at: 1)])
		try tree.setParent(
			1,
			to: MLS.TreeKEM.ParentNode(
				encryptionKey: TagSlot(Data(parentKey.utf8)), parentHash: Data(),
				unmergedLeaves: []))
		return tree
	}

	@Test
	func joinedTreeValidatesEachNodeKeyOnceInOrder() throws {
		let tree = try syntheticTree([syntheticLeaf("a"), syntheticLeaf("b", at: 1)])
		let spy = SpyKeyProvider()
		let given = [Self.key("z"), Self.key("a"), Self.key("m")]
		try MLS.GroupEngine.validateJoinedTree(
			tree, nodeKeys: given, treeHash: try tree.treeHash(Self.suite),
			provider: spy)
		#expect(spy.validatedKeys == given)
	}

	@Test
	func joinedTreeChecksNodeKindsBeforeAnyKey() throws {
		let tree = try MLS.TreeKEM.RatchetTree<TagSlot>(
			nodes: [
				.parent(
					MLS.TreeKEM.ParentNode(
						encryptionKey: TagSlot(Data("p".utf8)),
						parentHash: Data(),
						unmergedLeaves: [])),
				nil,
				.leaf(
					try SyntheticProjection.record(
						for: syntheticLeaf("b", at: 1))),
			])
		let spy = SpyKeyProvider(rejectedKeys: [Self.key("p")])
		#expect(throws: MLS.TreeKEM.TreeError.wrongNodeKind(index: 0)) {
			try MLS.GroupEngine.validateJoinedTree(
				tree, nodeKeys: [Self.key("p")], treeHash: Data(), provider: spy)
		}
		#expect(spy.validatedKeys.isEmpty)
	}

	@Test
	func joinedTreeChecksKeysBeforeParentHashChain() throws {
		let tree = try Self.treeWithUncoveredParent()
		let spy = SpyKeyProvider(rejectedKeys: [Self.key("a")])
		do {
			try MLS.GroupEngine.validateJoinedTree(
				tree, nodeKeys: [Self.key("a")], treeHash: Data(), provider: spy)
			Issue.record("expected invalidPublicKey")
		} catch MLS.CryptoError.invalidPublicKey {
		}
	}

	@Test
	func joinedTreeChecksParentHashBeforeDuplicateKeys() throws {
		let tree = try Self.treeWithUncoveredParent(parentKey: "a")
		#expect(throws: MLS.TreeKEM.TreeError.parentHashMismatch) {
			try MLS.GroupEngine.validateJoinedTree(
				tree, nodeKeys: [], treeHash: Data(), provider: SpyKeyProvider())
		}
	}

	@Test
	func joinedTreeChecksDuplicateKeysBeforeTreeHash() throws {
		let tree = try syntheticTree([syntheticLeaf("a"), syntheticLeaf("a", at: 1)])
		#expect(throws: MLS.TreeKEM.TreeError.duplicateEncryptionKey(node: 2)) {
			try MLS.GroupEngine.validateJoinedTree(
				tree, nodeKeys: [], treeHash: Data("wrong".utf8),
				provider: SpyKeyProvider())
		}
	}

	@Test
	func joinedTreeRejectsDuplicateEncryptionKeys() throws {
		let tree = try syntheticTree([syntheticLeaf("a"), syntheticLeaf("a", at: 1)])
		#expect(throws: MLS.TreeKEM.TreeError.duplicateEncryptionKey(node: 2)) {
			try MLS.GroupEngine.validateJoinedTree(
				tree, nodeKeys: [], treeHash: try tree.treeHash(Self.suite),
				provider: SpyKeyProvider())
		}
	}

	@Test
	func joinedTreeRejectsTreeHashMismatch() throws {
		let tree = try syntheticTree([syntheticLeaf("a"), syntheticLeaf("b", at: 1)])
		#expect(throws: MLS.TreeKEM.TreeError.treeHashMismatch) {
			try MLS.GroupEngine.validateJoinedTree(
				tree, nodeKeys: [], treeHash: Data("wrong".utf8),
				provider: SpyKeyProvider())
		}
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
