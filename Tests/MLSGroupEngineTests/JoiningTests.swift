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

	private static let customExtension = MLS.ExtensionType(rawValue: 0xF001)

	private func roster(
		_ leaves: [SyntheticLeaf], requirements: MLS.RequiredCapabilities? = nil
	) throws -> [MLS.RosterEntry] {
		try SyntheticProjection.validatedRoster(
			leaves.enumerated().map {
				(MLS.LeafIndex(value: UInt32($0.offset)), $0.element)
			},
			groupID: syntheticGroupID, groupRequirements: requirements,
			provider: Self.suite)
	}

	@Test
	func treeLeavesReturnVerifiedRosterInLeafOrder() throws {
		let first = syntheticLeaf("a", sigKey: "x", at: 3)
		let second = syntheticLeaf(
			"b", sigKey: "y", at: 7, credential: .basic(identity: Data("other".utf8)))
		let entries = try SyntheticProjection.validatedRoster(
			[(MLS.LeafIndex(value: 3), first), (MLS.LeafIndex(value: 7), second)],
			groupID: syntheticGroupID, groupRequirements: nil, provider: Self.suite)
		#expect(
			entries == [
				MLS.RosterEntry(
					leaf: MLS.LeafIndex(value: 3),
					presentation: SyntheticProjection.view(of: first)
						.presentation),
				MLS.RosterEntry(
					leaf: MLS.LeafIndex(value: 7),
					presentation: SyntheticProjection.view(of: second)
						.presentation),
			])
		#expect(entries[1].presentation.signatureKey == second.view.signatureKey)
		#expect(entries[1].presentation.credential == second.view.credential)
	}

	@Test
	func treeLeavesRejectLeafSignedForAnotherPlacement() throws {
		#expect(throws: SyntheticError.badLeafSignature) {
			try roster([syntheticLeaf("a", at: 0, signedLeafIndex: 5)])
		}
		#expect(throws: SyntheticError.badLeafSignature) {
			try roster([syntheticLeaf("a", signedGroupID: Data("elsewhere".utf8))])
		}
	}

	@Test
	func treeLeavesCheckSignatureBeforePolicy() throws {
		let bad = syntheticLeaf("a", credentials: [], signedLeafIndex: 5)
		#expect(throws: SyntheticError.badLeafSignature) { try roster([bad]) }
	}

	@Test
	func treeLeavesJudgePolicyAgainstWholeMembership() throws {
		let other = MLS.CredentialType(rawValue: 0x9999)
		let plain = syntheticLeaf("a", sigKey: "x", at: 0)
		let later = syntheticLeaf(
			"b", sigKey: "y", at: 1, credential: .other(type: other, data: Data()),
			credentials: [MLS.CredentialType(.basic), other])
		#expect(throws: MLS.GroupError.memberCredentialUnsupportedByLeaf) {
			try roster([plain, later])
		}
	}

	@Test
	func treeLeavesEnforceGroupRequirements() throws {
		let requirements = MLS.RequiredCapabilities(extensionTypes: [Self.customExtension])
		#expect(throws: MLS.GroupError.requiredCapabilitiesNotMet) {
			try roster([syntheticLeaf("a")], requirements: requirements)
		}
		_ = try roster(
			[syntheticLeaf("a", capabilityExtensions: [Self.customExtension])],
			requirements: requirements)
	}

	@Test
	func treeLeavesCheckPolicyBeforeSignatureKeyUniqueness() throws {
		var second = syntheticLeaf("b", sigKey: "x", at: 1)
		second.view.extensions = [MLS.Extension(type: Self.customExtension, data: Data())]
		#expect(throws: MLS.GroupError.unsupportedExtensionInLeaf(Self.customExtension)) {
			try roster([syntheticLeaf("a", sigKey: "x", at: 0), second])
		}
	}

	@Test
	func treeLeavesJudgeAsTreeWalkWithoutClock() throws {
		let expired = MLS.LeafNodeSource.keyPackage(MLS.Lifetime(notBefore: 0, notAfter: 1))
		let entries = try roster([
			syntheticLeaf("a", sigKey: "x", at: 0, source: expired),
			syntheticLeaf("b", sigKey: "y", at: 1, source: .update),
			syntheticLeaf("c", sigKey: "z", at: 2, source: .commit(parentHash: Data())),
		])
		#expect(entries.count == 3)
	}

	@Test
	func treeLeavesRejectDuplicateSignatureKey() throws {
		#expect(throws: MLS.GroupError.duplicateSignatureKey(leaf: MLS.LeafIndex(value: 1)))
		{
			try roster([
				syntheticLeaf("a", sigKey: "x", at: 0),
				syntheticLeaf("b", sigKey: "x", at: 1),
			])
		}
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
