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
					try SyntheticProjection.encodeRecord(
						syntheticLeaf("b", at: 1))),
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
		#expect(throws: MLS.GroupError.duplicateSignatureKey(leaf: MLS.LeafIndex(value: 5)))
		{
			try SyntheticProjection.validatedRoster(
				[
					(
						MLS.LeafIndex(value: 2),
						syntheticLeaf("a", sigKey: "x", at: 2)
					),
					(
						MLS.LeafIndex(value: 5),
						syntheticLeaf("b", sigKey: "x", at: 5)
					),
				],
				groupID: syntheticGroupID, groupRequirements: nil,
				provider: Self.suite)
		}
	}

	// MARK: Adoption

	private enum CheckError: Error, Equatable { case rejected }

	private struct Fixture {
		var input: MLS.GroupEngine.JoinInput<SyntheticProjection>
		var epoch: MLS.KeySchedule.Epoch
		var leafSecretKey: MLS.HpkeSecretKey
	}

	private func bytes(_ secret: SecretBytes) -> Data { secret.withUnsafeBytes { Data($0) } }

	private func makeFixture(
		tree: MLS.TreeKEM.RatchetTree<TagSlot>? = nil, pathSecret: SecretBytes? = nil,
		corruptTag: Bool = false, myLeaf: UInt32 = 1
	) throws -> Fixture {
		let tree =
			try tree ?? syntheticTree([syntheticLeaf("a"), syntheticLeaf("b", at: 1)])
		let context = MLS.GroupContext(
			version: .mls10, cipherSuite: .curve25519Aes128, groupID: syntheticGroupID,
			epoch: 5, treeHash: try tree.treeHash(Self.suite),
			confirmedTranscriptHash: Data("confirmed".utf8), extensions: [])
		let zeros = try SecretBytes(bytes: Data(repeating: 0, count: Self.suite.hashSize))
		let epoch = try MLS.KeySchedule.advance(
			Self.suite, initSecret: zeros, commitSecret: zeros,
			pskSecret: try MLS.KeySchedule.pskSecret(Self.suite, psks: []),
			groupContext: try context.mlsEncoded())
		var tag = try MLS.Framing.confirmationTag(
			Self.suite, confirmationKey: epoch.confirmationKey,
			confirmedTranscriptHash: context.confirmedTranscriptHash
		).data
		if corruptTag { tag[0] ^= 0xFF }
		let leafSecretKey = try MLS.HpkeSecretKey(Data(repeating: 0x21, count: 32))
		return Fixture(
			input: MLS.GroupEngine.JoinInput(
				context: context, tree: tree,
				memberViews: try syntheticMembers(of: tree),
				signer: MLS.LeafIndex(value: 0),
				myLeafIndex: MLS.LeafIndex(value: myLeaf),
				leafSecretKey: leafSecretKey,
				pathSecret: pathSecret, epoch: epoch,
				confirmationTag: MLS.ConfirmationTag(tag)),
			epoch: epoch, leafSecretKey: leafSecretKey)
	}

	/// A two-leaf tree whose root commits to the key `pathSecret` derives, as a
	/// committer at leaf 0 would have left it.
	private func makePathTree(pathSecret: SecretBytes) throws
		-> MLS.TreeKEM.RatchetTree<TagSlot>
	{
		var tree = try syntheticTree([syntheticLeaf("a"), syntheticLeaf("b", at: 1)])
		let publicKey = try MLS.TreeKEM.nodeKeyPair(Self.suite, pathSecret: pathSecret)
			.publicKey
		try tree.setParent(
			1,
			to: MLS.TreeKEM.ParentNode(
				encryptionKey: TagSlot(publicKey.data), parentHash: Data(),
				unmergedLeaves: []))
		return tree
	}

	private func makePathSecret(_ byte: UInt8) throws -> SecretBytes {
		try SecretBytes(bytes: Data(repeating: byte, count: Self.suite.hashSize))
	}

	private func join(
		_ fixture: Fixture,
		postJoinCheck: (
			(MLS.GroupContext, MLS.TreeKEM.RatchetTree<TagSlot>) throws -> Void
		)? = nil
	) throws -> (
		core: MLS.GroupEngine.Core<SyntheticProjection>, localClient: MLS.LocalClient
	) {
		try MLS.GroupEngine.Core<SyntheticProjection>.makeJoined(
			fixture.input, provider: Self.suite, postJoinCheck: postJoinCheck)
	}

	@Test
	func joinedCoreCarriesContextAndTree() throws {
		let fixture = try makeFixture()
		let (core, _) = try join(fixture)
		#expect(core.context == fixture.input.context)
		#expect(try core.tree.treeHash(Self.suite) == fixture.input.context.treeHash)
	}

	@Test
	func joinedCoreChainsInterimTranscriptHash() throws {
		let fixture = try makeFixture()
		let (core, _) = try join(fixture)
		#expect(
			core.interimTranscriptHash
				== (try MLS.Framing.interimTranscriptHash(
					Self.suite,
					confirmed: fixture.input.context.confirmedTranscriptHash,
					confirmationTag: fixture.input.confirmationTag)))
	}

	@Test
	func joinedCoreRetainsEpochSecretsAndResumptionPsk() throws {
		let fixture = try makeFixture()
		let (core, _) = try join(fixture)
		#expect(bytes(core.epoch.initSecret) == bytes(fixture.epoch.initSecret))
		#expect(bytes(core.epoch.exporterSecret) == bytes(fixture.epoch.exporterSecret))
		#expect(core.epoch.epochAuthenticator == fixture.epoch.epochAuthenticator)
		#expect(Set(core.resumptionPsks.keys) == [5])
		#expect(
			bytes(try #require(core.resumptionPsks[5]))
				== bytes(fixture.epoch.resumptionPsk))
		#expect(Set(core.messageSecrets.keys) == [5])
		#expect(Set(core.exporterTrees.keys) == [5])
	}

	@Test
	func joinedLocalClientHoldsLeafSecretKey() throws {
		let fixture = try makeFixture()
		let (_, localClient) = try join(fixture)
		#expect(localClient.leafIndex == MLS.LeafIndex(value: 1))
		#expect(Set(localClient.secretKeys.keys) == [2])
		#expect(
			localClient.secretKeys[2].map { bytes($0.data) }
				== bytes(fixture.leafSecretKey.data))
	}

	@Test
	func joinInstallsPathSecretKeysIntoLocalClient() throws {
		let pathSecret = try makePathSecret(0x42)
		let tree = try makePathTree(pathSecret: pathSecret)
		let fixture = try makeFixture(tree: tree, pathSecret: pathSecret)
		let (_, localClient) = try join(fixture)
		#expect(Set(localClient.secretKeys.keys) == [1, 2])
		#expect(
			localClient.secretKeys[2].map { bytes($0.data) }
				== bytes(fixture.leafSecretKey.data))
		let rootKey = try MLS.TreeKEM.nodeKeyPair(Self.suite, pathSecret: pathSecret)
			.secretKey
		#expect(
			localClient.secretKeys[1].map { bytes($0.data) }
				== bytes(rootKey.data))
	}

	@Test
	func joinInstallsPathKeysFromCommonAncestorOfNonSiblingSigner() throws {
		let pathSecret = try makePathSecret(0x42)
		var tree = try syntheticTree([
			syntheticLeaf("a"), syntheticLeaf("b", at: 1), syntheticLeaf("c", at: 2),
		])
		let publicKey = try MLS.TreeKEM.nodeKeyPair(Self.suite, pathSecret: pathSecret)
			.publicKey
		try tree.setParent(
			3,
			to: MLS.TreeKEM.ParentNode(
				encryptionKey: TagSlot(publicKey.data), parentHash: Data(),
				unmergedLeaves: []))
		let fixture = try makeFixture(tree: tree, pathSecret: pathSecret, myLeaf: 2)
		let (_, localClient) = try join(fixture)
		let rootKey = try MLS.TreeKEM.nodeKeyPair(Self.suite, pathSecret: pathSecret)
			.secretKey
		#expect(Set(localClient.secretKeys.keys) == [3, 4])
		#expect(
			localClient.secretKeys[3].map { bytes($0.data) } == bytes(rootKey.data))
	}

	@Test
	func joinRejectsMismatchedPathSecretBeforeConfirmationTag() throws {
		let tree = try makePathTree(pathSecret: try makePathSecret(0x42))
		let fixture = try makeFixture(
			tree: tree, pathSecret: try makePathSecret(0x43), corruptTag: true)
		#expect(throws: MLS.TreeKEM.TreeError.publicKeyMismatch) {
			_ = try join(fixture)
		}
	}

	@Test
	func joinRejectsConfirmationTagMismatch() throws {
		let fixture = try makeFixture(corruptTag: true)
		#expect(throws: MLS.GroupError.confirmationTagMismatch) {
			_ = try join(fixture)
		}
	}

	@Test
	func postJoinCheckSeesJoinedContextAndTree() throws {
		let fixture = try makeFixture()
		var seen: (MLS.GroupContext, Data)?
		_ = try join(fixture) { context, tree in
			seen = (context, try tree.treeHash(Self.suite))
		}
		#expect(seen?.0 == fixture.input.context)
		#expect(seen?.1 == fixture.input.context.treeHash)
	}

	@Test
	func postJoinCheckFailureRejectsJoin() throws {
		let fixture = try makeFixture()
		#expect(throws: CheckError.rejected) {
			_ = try join(fixture) { _, _ in throw CheckError.rejected }
		}
	}

	@Test
	func postJoinCheckDoesNotRunOnConfirmationTagMismatch() throws {
		let fixture = try makeFixture(corruptTag: true)
		var ran = false
		#expect(throws: MLS.GroupError.confirmationTagMismatch) {
			_ = try join(fixture) { _, _ in ran = true }
		}
		#expect(!ran)
	}
}
