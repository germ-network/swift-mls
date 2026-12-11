import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSGroupEngine
import MLSKeySchedule
import MLSSecretTree
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes
import Testing

/// Optional HPKE keys in `encryptionKey(of:)` and
/// `CommitInput.path.nodes`, validating each present key once and binding it
/// to its slot.
@Suite struct OptionalKeysTests {
	private typealias Projection = SyntheticProjection
	private static let suite = SwiftCryptoProvider().cipherSuiteProvider(
		for: .curve25519Aes128)!

	private func index(_ value: UInt32) -> MLS.LeafIndex { MLS.LeafIndex(value: value) }

	private func makeContext(epoch: UInt64 = 1, treeHash: Data = Data()) -> MLS.GroupContext {
		MLS.GroupContext(
			version: .mls10, cipherSuite: .curve25519Aes128, groupID: syntheticGroupID,
			epoch: epoch, treeHash: treeHash, confirmedTranscriptHash: Data(),
			extensions: [])
	}

	private func makeTwoMemberGroup(
		provider: SpyKeyProvider = SpyKeyProvider()
	) throws -> (
		core: MLS.GroupEngine.Core<Projection>,
		memberships: [MLS.Membership],
		pathResult: (
			leaf: SyntheticLeaf,
			nodes: [(
				node: MLS.TreeKEM.PathNode<TagSlot>, publicKey: MLS.HpkePublicKey?
			)],
			transcriptInput: Data,
			confirmationTag: MLS.ConfirmationTag
		)
	) {
		let k0 = try provider.hpkeGenerateKeyPair()
		let k1 = try provider.hpkeGenerateKeyPair()
		var leaf0 = syntheticLeaf("a", at: 0)
		leaf0.view.encryptionKey = TagSlot(k0.1.data)
		var leaf1 = syntheticLeaf("b", at: 1)
		leaf1.view.encryptionKey = TagSlot(k1.1.data)
		let tree = try syntheticTree([leaf0, leaf1])
		let core = MLS.GroupEngine.Core<Projection>(
			context: makeContext(treeHash: try tree.treeHash(provider)),
			tree: tree,
			memberViews: try syntheticMembers(of: tree),
			interimTranscriptHash: Data(repeating: 0xAA, count: provider.hashSize),
			epoch: MLS.EpochSecrets(
				restoringInitSecret: try SecretBytes(
					bytes: Data(repeating: 0x01, count: 32)),
				exporterSecret: try SecretBytes(
					bytes: Data(repeating: 0x02, count: 32)),
				epochAuthenticator: Data(repeating: 0x03, count: 32),
				membershipKey: try SecretBytes(
					bytes: Data(repeating: 0x04, count: 32))),
			resumptionPsks: [:])
		let m0 = MLS.Membership(leafIndex: index(0), secretKeys: [0: k0.0])
		let m1 = MLS.Membership(leafIndex: index(1), secretKeys: [2: k1.0])

		let newLeafKey = try provider.hpkeGenerateKeyPair()
		var capturedNodes: [MLS.TreeKEM.PathNode<MLS.HpkePublicKey>] = []
		var capturedLeaf: SyntheticLeaf?
		let transcriptInput = Data("commit-frame".utf8)
		let constructed = try core.constructedCommit(
			committer: index(0),
			proposals: [],
			pathRandomness: (
				firstPathSecret: try SecretBytes(bytes: provider.randomBytes(32)),
				leafKey: newLeafKey.1,
				leafSecretKey: newLeafKey.0
			),
			requiresPath: false,
			memberships: [m0, m1],
			migratedUpdateSecrets: [:],
			psk: { _ in nil },
			currentTime: nil,
			provider: provider,
			keyFor: { _, slot in MLS.HpkePublicKey(slot.tag) },
			signLeaf: { parentHash, _, _, _ in
				var leaf = syntheticLeaf(
					"a2", at: 0, source: .commit(parentHash: parentHash))
				leaf.view.encryptionKey = TagSlot(newLeafKey.1.data)
				return leaf
			},
			frame: { path in
				capturedLeaf = path?.leaf
				capturedNodes = path?.nodes ?? []
				return transcriptInput
			})
		let nodes = capturedNodes.map {
			(
				node: MLS.TreeKEM.PathNode(
					encryptionKey: TagSlot($0.encryptionKey.data),
					encryptedPathSecrets: $0.encryptedPathSecrets),
				publicKey: Optional($0.encryptionKey)
			)
		}
		return (
			core, [m0, m1],
			(
				try #require(capturedLeaf), nodes, transcriptInput,
				constructed.confirmationTag
			)
		)
	}

	/// Property: `validatedCommit` succeeds when `path.leaf` or `path.nodes`
	/// omit resolved HPKE keys (`publicKey == nil` / `keyResolved == false`).
	@Test
	func partialPathReceiveSucceedsWithMissingNodeKeys() throws {
		let setup = try makeTwoMemberGroup()
		var unresolvedLeaf = setup.pathResult.leaf
		unresolvedLeaf.keyResolved = false
		let missingNodes = setup.pathResult.nodes.map {
			(node: $0.node, publicKey: MLS.HpkePublicKey?.none)
		}

		let input = MLS.GroupEngine.CommitInput<Projection>(
			committer: index(0),
			proposals: [],
			path: (leaf: unresolvedLeaf, nodes: missingNodes),
			confirmedTranscriptHashInput: setup.pathResult.transcriptInput,
			confirmationTag: setup.pathResult.confirmationTag)

		let validated = try setup.core.validatedCommit(
			input, memberships: [setup.memberships[1]],
			psk: { _ in nil }, currentTime: nil, provider: Self.suite)
		let delta = validated.takeDelta()
		#expect(delta.newContext.epoch == 2)
		#expect(
			delta.newTree.parent(at: 1)?.encryptionKey
				== missingNodes[0].node.encryptionKey)
	}

	/// Property: when a path node supplies a key whose commitment does not
	/// match `node.encryptionKey`, `validatedCommit` rejects with `publicKeyMismatch`.
	@Test
	func pathNodeKeyNotMatchingSlotIsRejected() throws {
		let setup = try makeTwoMemberGroup()
		let wrongKey = try Self.suite.hpkeGenerateKeyPair().1
		let mismatchedNodes = setup.pathResult.nodes.map {
			(node: $0.node, publicKey: Optional(wrongKey))
		}
		let input = MLS.GroupEngine.CommitInput<Projection>(
			committer: index(0),
			proposals: [],
			path: (leaf: setup.pathResult.leaf, nodes: mismatchedNodes),
			confirmedTranscriptHashInput: setup.pathResult.transcriptInput,
			confirmationTag: setup.pathResult.confirmationTag)

		#expect(throws: MLS.TreeKEM.TreeError.publicKeyMismatch) {
			_ = try setup.core.validatedCommit(
				input, memberships: [setup.memberships[1]],
				psk: { _ in nil }, currentTime: nil, provider: Self.suite)
		}
	}

	/// Property: `validatedCommit` validates each present path key (leaf and
	/// resolved nodes) exactly once, skipping `nil` keys.
	@Test
	func presentPathKeysValidatedOnce() throws {
		let setup = try makeTwoMemberGroup()
		let spy = SpyKeyProvider()
		let leafKey = try #require(Projection.encryptionKey(of: setup.pathResult.leaf))
		let nodeKey = try #require(setup.pathResult.nodes[0].publicKey)

		let input = MLS.GroupEngine.CommitInput<Projection>(
			committer: index(0),
			proposals: [],
			path: (leaf: setup.pathResult.leaf, nodes: setup.pathResult.nodes),
			confirmedTranscriptHashInput: setup.pathResult.transcriptInput,
			confirmationTag: setup.pathResult.confirmationTag)
		_ = try setup.core.validatedCommit(
			input, memberships: [setup.memberships[1]],
			psk: { _ in nil }, currentTime: nil, provider: spy)
		#expect(spy.validatedKeys == [leafKey, nodeKey])

		let spyOmitted = SpyKeyProvider()
		var unresolvedLeaf = setup.pathResult.leaf
		unresolvedLeaf.keyResolved = false
		let inputOmitted = MLS.GroupEngine.CommitInput<Projection>(
			committer: index(0),
			proposals: [],
			path: (
				leaf: unresolvedLeaf,
				nodes: setup.pathResult.nodes.map {
					(node: $0.node, publicKey: nil)
				}
			),
			confirmedTranscriptHashInput: setup.pathResult.transcriptInput,
			confirmationTag: setup.pathResult.confirmationTag)
		_ = try setup.core.validatedCommit(
			inputOmitted, memberships: [setup.memberships[1]],
			psk: { _ in nil }, currentTime: nil, provider: spyOmitted)
		#expect(spyOmitted.validatedKeys.isEmpty)
	}

	/// Property: an Update proposal whose leaf has `keyResolved == false`
	/// skips `validateHpkePublicKey` while still running signature and policy checks.
	@Test
	func updateWithUnresolvedKeySkipsKeyValidation() throws {
		let tree = try syntheticTree(["a", "b"].map { syntheticLeaf($0) })
		let spy = SpyKeyProvider(rejectedKeys: [MLS.HpkePublicKey(Data("b2".utf8))])
		let updateLeaf = syntheticLeaf(
			"b2", at: 1, source: .update, signedLeafIndex: 1, keyResolved: false)

		let changes = try Projection.validateProposalList(
			[(.update(updateLeaf), .member(index(1)))],
			committer: index(0),
			tree: tree,
			memberViews: try syntheticMembers(of: tree),
			groupContext: makeContext(),
			groupRequirements: nil,
			currentTime: nil,
			provider: spy)
		#expect(changes.count == 1)
		#expect(spy.validatedKeys.isEmpty)
	}

	/// Property: `validateJoinedTree` validates only the resolved `nodeKeys`
	/// subset and `Core.makeJoined` installs the `JoinInput.memberViews` roster
	/// including leaves with `keyResolved == false`.
	@Test
	func joinWithUnresolvedKeysValidatesGivenSubset() throws {
		let leaf0 = syntheticLeaf("a", at: 0)
		let leaf1 = syntheticLeaf("b", at: 1, keyResolved: false)
		let tree = try syntheticTree([leaf0, leaf1])
		let hash = try tree.treeHash(Self.suite)
		let resolvedKeys = [leaf0, leaf1].compactMap { Projection.encryptionKey(of: $0) }
		let spy = SpyKeyProvider()

		try MLS.GroupEngine.validateJoinedTree(
			tree, nodeKeys: resolvedKeys, treeHash: hash, provider: spy)
		let k0 = try #require(Projection.encryptionKey(of: leaf0))
		#expect(spy.validatedKeys == [k0])

		let context = makeContext(epoch: 3, treeHash: hash)
		let zeros = try SecretBytes(bytes: Data(repeating: 0, count: Self.suite.hashSize))
		let epoch = try MLS.KeySchedule.advance(
			Self.suite, initSecret: zeros, commitSecret: zeros,
			pskSecret: try MLS.KeySchedule.pskSecret(Self.suite, psks: []),
			groupContext: try context.mlsEncoded())
		let tag = try MLS.Framing.confirmationTag(
			Self.suite, confirmationKey: epoch.confirmationKey,
			confirmedTranscriptHash: context.confirmedTranscriptHash)
		let joinMemberViews = try syntheticMembers(of: tree)
		let leafSecretKey = try MLS.HpkeSecretKey(Data(repeating: 0x21, count: 32))
		let (core, _) = try MLS.GroupEngine.Core<Projection>.makeJoined(
			MLS.GroupEngine.JoinInput(
				context: context, tree: tree, memberViews: joinMemberViews,
				signer: index(0), myLeafIndex: index(1),
				leafSecretKey: leafSecretKey, pathSecret: nil,
				epoch: epoch, confirmationTag: tag),
			provider: spy)
		#expect(core.memberViews == joinMemberViews)
		#expect(spy.validatedKeys == [k0])
	}
}
