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

/// `Core.memberViews` maintains `LeafView<P.Slot>` for every
/// non-blank leaf and the engine reads views from it rather than decoding tree
/// records.
@Suite struct RosterTests {
	private typealias Projection = SyntheticProjection
	private static let suite = SwiftCryptoProvider().cipherSuiteProvider(
		for: .curve25519Aes128)!

	private func index(_ value: UInt32) -> MLS.LeafIndex { MLS.LeafIndex(value: value) }

	private func makeContext(epoch: UInt64 = 1, treeHash: Data = Data()) -> MLS.GroupContext {
		MLS.GroupContext(
			version: .mls10, cipherSuite: .curve25519Aes128, groupID: syntheticGroupID,
			epoch: epoch, treeHash: treeHash,
			confirmedTranscriptHash: Data("confirmed".utf8),
			extensions: [])
	}

	private func makeEpochSecrets() throws -> MLS.EpochSecrets {
		MLS.EpochSecrets(
			restoringInitSecret: try SecretBytes(
				bytes: Data(repeating: 0x01, count: 32)),
			exporterSecret: try SecretBytes(bytes: Data(repeating: 0x02, count: 32)),
			epochAuthenticator: Data(repeating: 0x03, count: 32),
			membershipKey: try SecretBytes(bytes: Data(repeating: 0x04, count: 32)))
	}

	private func makeCore(
		leaves: [SyntheticLeaf?],
		membersOverride: [MLS.LeafIndex: MLS.GroupEngine.LeafView<TagSlot>]? = nil
	) throws -> MLS.GroupEngine.Core<Projection> {
		let tree = try syntheticTree(leaves)
		let members: [MLS.LeafIndex: MLS.GroupEngine.LeafView<TagSlot>]
		if let membersOverride {
			members = membersOverride
		} else {
			var built: [MLS.LeafIndex: MLS.GroupEngine.LeafView<TagSlot>] = [:]
			for (i, leaf) in leaves.enumerated() {
				if let leaf {
					built[index(UInt32(i))] = try Projection.storage(for: leaf)
						.view
				}
			}
			members = built
		}
		return MLS.GroupEngine.Core<Projection>(
			context: makeContext(treeHash: try tree.treeHash(Self.suite)),
			tree: tree,
			memberViews: members,
			interimTranscriptHash: Data(repeating: 0xAA, count: Self.suite.hashSize),
			epoch: try makeEpochSecrets(),
			resumptionPsks: [:])
	}

	@Test("The roster lists occupied leaves in leaf order and omits blank ones")
	func rosterIsInLeafOrderWithoutBlanks() throws {
		let occupied: [UInt32] = [0, 2, 3, 5, 6, 7, 9]
		let leaves = (0..<10).map { i in
			occupied.contains(UInt32(i)) ? syntheticLeaf("m\(i)", at: UInt32(i)) : nil
		}
		let core = try makeCore(leaves: leaves)

		#expect(core.roster.map(\.leaf.value) == occupied)
		#expect(
			core.roster.map(\.presentation)
				== leaves.compactMap { $0?.view.presentation })
	}

	/// Property: `Core.memberViews` tracks Add, Update, Remove, and UpdatePath leaf
	/// replacement, and its keys always equal `tree.nonBlankLeaves()` indices.
	@Test
	func rosterTracksAddUpdateRemoveAndPathLeaf() throws {
		let provider = SpyKeyProvider()
		let keys0 = try provider.hpkeGenerateKeyPair()
		let keys1 = try provider.hpkeGenerateKeyPair()
		let keys2 = try provider.hpkeGenerateKeyPair()
		var leaf0 = syntheticLeaf("a", at: 0)
		leaf0.view.encryptionKey = TagSlot(keys0.1.data)
		var leaf1 = syntheticLeaf("b", at: 1)
		leaf1.view.encryptionKey = TagSlot(keys1.1.data)
		var leaf2 = syntheticLeaf("c", at: 2)
		leaf2.view.encryptionKey = TagSlot(keys2.1.data)

		let core = try makeCore(leaves: [leaf0, leaf1, leaf2])
		let membership0 = MLS.Membership(leafIndex: index(0), secretKeys: [0: keys0.0])

		let addLeaf = syntheticLeaf("d", at: 3)
		let updateKey = try provider.hpkeGenerateKeyPair()
		var updateLeaf = syntheticLeaf("b2", at: 1, source: .update)
		updateLeaf.view.encryptionKey = TagSlot(updateKey.1.data)
		let membership1WithPending = MLS.Membership(
			leafIndex: index(1),
			secretKeys: [2: keys1.0],
			pendingUpdate: (
				epoch: core.context.epoch, node: 2,
				updates: [(publicKey: updateKey.1, secret: updateKey.0)]
			))
		let proposals: [(proposal: SyntheticProposal, sender: MLS.Sender)] = [
			(.update(updateLeaf), .member(index(1))),
			(.remove(index(2)), .member(index(0))),
			(.add(syntheticKeyPackage(addLeaf)), .newMemberCommit),
		]

		let newPathLeafKey = try provider.hpkeGenerateKeyPair()
		let constructed = try core.constructedCommit(
			committer: index(0),
			proposals: proposals,
			pathRandomness: (
				firstPathSecret: try SecretBytes(bytes: provider.randomBytes(32)),
				leafKey: newPathLeafKey.1,
				leafSecretKey: newPathLeafKey.0
			),
			requiresPath: false,
			memberships: [membership0, membership1WithPending],
			migratedUpdateSecrets: [:],
			psk: { _ in nil },
			currentTime: nil,
			provider: provider,
			keyFor: { _, slot in MLS.HpkePublicKey(slot.tag) },
			signLeaf: { parentHash, _, _ in
				var leaf = syntheticLeaf(
					"a2", at: 0, source: .commit(parentHash: parentHash))
				leaf.view.encryptionKey = TagSlot(newPathLeafKey.1.data)
				return leaf
			},
			frame: { _ in Data("frame".utf8) })

		let delta = constructed.takeValidated().takeDelta()
		let (nextCore, _) = try delta.apply(
			onto: core, memberships: [membership0, membership1WithPending])

		#expect(
			Set(nextCore.memberViews.keys)
				== Set(nextCore.tree.nonBlankLeaves().map(\.index)))
		#expect(Set(nextCore.memberViews.keys) == [index(0), index(1), index(2)])
		#expect(
			nextCore.memberViews[index(0)]?.encryptionKey
				== TagSlot(newPathLeafKey.1.data))
		#expect(
			nextCore.memberViews[index(1)]?.encryptionKey
				== updateLeaf.view.encryptionKey)
		#expect(
			nextCore.memberViews[index(2)]?.encryptionKey == addLeaf.view.encryptionKey)
	}

	/// Property: when a leaf's in-memory view differs from its stored record
	/// view (non-canonical credential), `Core.memberViews` stores the record view
	/// from `storage(for:).view`, while `CommitEffects` receives the in-memory view.
	@Test
	func rosterKeepsRecordViewNotInMemoryView() throws {
		let nonCanonical = MLS.Credential.other(
			type: MLS.CredentialType(.basic), data: Data("x".utf8))
		let provider = SpyKeyProvider()
		let keys0 = try provider.hpkeGenerateKeyPair()
		var leaf0 = syntheticLeaf("a", at: 0)
		leaf0.view.encryptionKey = TagSlot(keys0.1.data)

		let core = try makeCore(leaves: [leaf0])
		let membership0 = MLS.Membership(leafIndex: index(0), secretKeys: [0: keys0.0])
		let addedLeaf = syntheticLeaf("b", at: 1, credential: nonCanonical)

		let constructed = try core.constructedCommit(
			committer: index(0),
			proposals: [(.add(syntheticKeyPackage(addedLeaf)), .newMemberCommit)],
			pathRandomness: nil,
			requiresPath: false,
			memberships: [membership0],
			migratedUpdateSecrets: [:],
			psk: { _ in nil },
			currentTime: nil,
			provider: provider,
			keyFor: { _, _ in nil },
			signLeaf: { _, _, _ in fatalError("pathless") },
			frame: { _ in Data("frame".utf8) })

		let validated = constructed.takeValidated()
		let addedEffect = validated.effects.events.first {
			if case .added = $0 { return true }
			return false
		}
		if case .added(_, let presentation)? = addedEffect {
			#expect(presentation.credential == nonCanonical)
		} else {
			Issue.record("expected added effect")
		}

		let delta = validated.takeDelta()
		let (nextCore, _) = try delta.apply(onto: core, memberships: [membership0])
		let expectedStoredView = try Projection.storage(for: addedLeaf).view
		#expect(nextCore.memberViews[index(1)]?.credential == expectedStoredView.credential)
		#expect(nextCore.memberViews[index(1)]?.credential != nonCanonical)
	}

	/// Property: `Core.makeJoined` populates `Core.memberViews` directly from
	/// `JoinInput.memberViews` without decoding `tree` records.
	@Test
	func joinedCoreRosterComesFromJoinInput() throws {
		let tree = try syntheticTree([syntheticLeaf("a", at: 0), syntheticLeaf("b", at: 1)])
		let context = makeContext(epoch: 5, treeHash: try tree.treeHash(Self.suite))
		let zeros = try SecretBytes(bytes: Data(repeating: 0, count: Self.suite.hashSize))
		let epoch = try MLS.KeySchedule.advance(
			Self.suite, initSecret: zeros, commitSecret: zeros,
			pskSecret: try MLS.KeySchedule.pskSecret(Self.suite, psks: []),
			groupContext: try context.mlsEncoded())
		let tag = try MLS.Framing.confirmationTag(
			Self.suite, confirmationKey: epoch.confirmationKey,
			confirmedTranscriptHash: context.confirmedTranscriptHash)
		let customView0 = syntheticView(key: "custom0", sigKey: "custom-sig-0")
		let customView1 = syntheticView(key: "custom1", sigKey: "custom-sig-1")
		let joinMembers: [MLS.LeafIndex: MLS.GroupEngine.LeafView<TagSlot>] = [
			index(0): customView0,
			index(1): customView1,
		]

		let leafSecretKey = try MLS.HpkeSecretKey(Data(repeating: 0x21, count: 32))
		let (core, _) = try MLS.GroupEngine.Core<Projection>.makeJoined(
			MLS.GroupEngine.JoinInput(
				context: context, tree: tree, memberViews: joinMembers,
				signer: index(0), myLeafIndex: index(1),
				leafSecretKey: leafSecretKey, pathSecret: nil,
				epoch: epoch, confirmationTag: tag),
			provider: Self.suite)

		#expect(core.memberViews[index(0)] == customView0)
		#expect(core.memberViews[index(1)] == customView1)
	}

	/// Property: engine operations (`validateProposalList`, `applyProposals`,
	/// `validatedCommit`, `constructedCommit`, `makeEpochMessageState`) read
	/// `Core.memberViews` and never decode `tree` records.
	@Test
	func staleRosterIsNotReadFromTree() throws {
		let provider = SpyKeyProvider()
		let keys0 = try provider.hpkeGenerateKeyPair()
		let keys1 = try provider.hpkeGenerateKeyPair()
		var leaf0 = syntheticLeaf("a", at: 0)
		leaf0.view.encryptionKey = TagSlot(keys0.1.data)
		var leaf1 = syntheticLeaf("b", at: 1)
		leaf1.view.encryptionKey = TagSlot(keys1.1.data)

		// Put a distinct signature key in `members` that differs from `tree`'s encoded record.
		let overrideSigKey = MLS.SignaturePublicKey(Data("roster-sig-0".utf8))
		var rosterView0 = try Projection.storage(for: leaf0).view
		rosterView0.signatureKey = overrideSigKey
		let rosterView1 = try Projection.storage(for: leaf1).view

		let core = try makeCore(
			leaves: [leaf0, leaf1],
			membersOverride: [index(0): rosterView0, index(1): rosterView1])

		// 1. makeEpochMessageState reads signatureKeys from `memberViews`, not `tree`.
		let (store, _) = try MLS.GroupEngine.Core<Projection>.makeEpochMessageState(
			context: core.context,
			senderDataSecret: Data(repeating: 0x11, count: 32),
			encryptionSecret: Data(repeating: 0x22, count: 32),
			applicationExportSecret: Data(repeating: 0x33, count: 32),
			memberViews: core.memberViews,
			leafCount: core.tree.leafCount)
		#expect(store.signatureKeys[index(0)] == overrideSigKey)

		// 2. applyProposals rejects duplicate signature key against `memberViews`, not `tree`.
		let dupLeaf = syntheticLeaf("c", sigKey: "roster-sig-0", at: 2)
		// `syntheticLeaf` prefixes `"sig-"`, so build one with the exact override key.
		var exactDupLeaf = dupLeaf
		exactDupLeaf.view.signatureKey = overrideSigKey
		#expect(throws: MLS.GroupError.duplicateSignatureKey(leaf: index(2))) {
			_ = try Projection.applyProposals(
				[(.add(syntheticKeyPackage(exactDupLeaf)), .newMemberCommit)],
				committer: index(0), to: core.tree, memberViews: core.memberViews)
		}

		// 3. constructedCommit reads `memberViews[committer]` for `committerChange.old` (via presentation).
		let membership0 = MLS.Membership(leafIndex: index(0), secretKeys: [0: keys0.0])
		let newLeafKey = try provider.hpkeGenerateKeyPair()
		let constructed = try core.constructedCommit(
			committer: index(0),
			proposals: [],
			pathRandomness: (
				firstPathSecret: try SecretBytes(bytes: provider.randomBytes(32)),
				leafKey: newLeafKey.1,
				leafSecretKey: newLeafKey.0
			),
			requiresPath: false,
			memberships: [membership0],
			migratedUpdateSecrets: [:],
			psk: { _ in nil },
			currentTime: nil,
			provider: provider,
			keyFor: { _, slot in MLS.HpkePublicKey(slot.tag) },
			signLeaf: { parentHash, _, _ in
				var leaf = syntheticLeaf(
					"a2", at: 0, source: .commit(parentHash: parentHash))
				leaf.view.encryptionKey = TagSlot(newLeafKey.1.data)
				return leaf
			},
			frame: { _ in Data("frame".utf8) })
		let credReplaced = constructed.takeValidated().effects.events.first {
			if case .credentialReplaced = $0 { return true }
			return false
		}
		if case .credentialReplaced(_, let old, _)? = credReplaced {
			#expect(old.signatureKey == overrideSigKey)
		} else {
			Issue.record(
				"expected credentialReplaced effect using roster's signatureKey")
		}
	}
}
