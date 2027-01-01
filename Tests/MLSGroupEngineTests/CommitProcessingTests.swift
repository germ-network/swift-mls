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

/// Commit processing over a profile that is not RFC 9420. Path decap needs
/// real HPKE material, so path commits are covered through the RFC profile's
/// suites; these pin the rules and ordering the engine owns.
@Suite struct CommitProcessingTests {
	private func index(_ value: UInt32) -> MLS.LeafIndex { MLS.LeafIndex(value: value) }

	private func groupContext(epoch: UInt64 = 1) -> MLS.GroupContext {
		MLS.GroupContext(
			version: .mls10, cipherSuite: .curve25519Aes128, groupID: syntheticGroupID,
			epoch: epoch, treeHash: Data(), confirmedTranscriptHash: Data(),
			extensions: [])
	}

	private func presentation(
		_ id: String, sigKey: String? = nil
	) -> MLS.CredentialPresentation {
		MLS.CredentialPresentation(
			credential: .basic(identity: Data(id.utf8)),
			signatureKey: MLS.SignaturePublicKey(Data((sigKey ?? "sig-\(id)").utf8)))
	}

	private func makeSecretKey(_ tag: UInt8) throws -> MLS.HpkeSecretKey {
		try MLS.HpkeSecretKey(Data(repeating: tag, count: 32))
	}

	private func makeSecret(_ tag: UInt8) throws -> SecretBytes {
		try SecretBytes(bytes: Data(repeating: tag, count: 32))
	}

	private func makeCore(
		epoch: UInt64 = 1,
		tree: MLS.TreeKEM.RatchetTree<TagSlot>? = nil,
		resumptionPsks: [UInt64: SecretBytes] = [:],
		messageSecrets: [UInt64: MLS.GroupEngine.MessageSecrets] = [:]
	) throws -> MLS.GroupEngine.Core<SyntheticProjection> {
		let resolvedTree = try tree ?? syntheticTree([syntheticLeaf("a", at: 0)])
		let epochSecrets = MLS.EpochSecrets(
			restoringInitSecret: try makeSecret(0x01),
			exporterSecret: try makeSecret(0x02),
			epochAuthenticator: Data(repeating: 0x03, count: 32),
			membershipKey: try makeSecret(0x04))
		return MLS.GroupEngine.Core(
			context: groupContext(epoch: epoch), tree: resolvedTree,
			memberViews: try syntheticMembers(of: resolvedTree),
			interimTranscriptHash: Data(), epoch: epochSecrets,
			resumptionPsks: resumptionPsks, messageSecrets: messageSecrets)
	}

	private func makeLocalClient(
		_ leaf: UInt32, secretKeys: [UInt32: MLS.HpkeSecretKey] = [:]
	) -> MLS.LocalClient {
		MLS.LocalClient(leafIndex: index(leaf), secretKeys: secretKeys)
	}

	private func makeMessageSecrets(
		epoch: UInt64 = 1, leafCount: UInt32 = 2
	) throws -> MLS.GroupEngine.MessageSecrets {
		try MLS.GroupEngine.MessageSecrets(
			groupContext: groupContext(epoch: epoch),
			senderDataSecret: try makeSecret(0x10),
			signatureKeys: [:],
			tree: MLS.SecretTree.ConsumingSecretTree(
				encryptionSecret: Data(repeating: 0x11, count: 32),
				leafCount: MLS.LeafCount(validating: leafCount)))
	}

	private func pathlessConfirmationTag(
		core: MLS.GroupEngine.Core<SyntheticProjection>,
		proposals: [(proposal: SyntheticProposal, sender: MLS.Sender)],
		committer: MLS.LeafIndex,
		psks: [(encodedID: Data, psk: SecretBytes)] = [],
		confirmedTranscriptHashInput: Data,
		provider: any MLS.CipherSuiteProvider
	) throws -> MLS.ConfirmationTag {
		let applied = try SyntheticProjection.applyProposals(
			proposals, committer: committer, to: core.tree,
			memberViews: core.memberViews)
		let commitSecret = try SecretBytes(
			bytes: Data(repeating: 0, count: provider.hashSize))
		let confirmedTranscriptHash = try MLS.Framing.confirmedTranscriptHash(
			provider, interimBefore: core.interimTranscriptHash,
			input: confirmedTranscriptHashInput)
		let newContext = MLS.GroupContext(
			version: core.context.version, cipherSuite: core.context.cipherSuite,
			groupID: core.context.groupID, epoch: try core.context.nextEpoch(),
			treeHash: try applied.tree.treeHash(provider),
			confirmedTranscriptHash: confirmedTranscriptHash,
			extensions: core.context.extensions)
		let pskSecret = try MLS.KeySchedule.pskSecret(provider, psks: psks)
		let newEpoch = try MLS.KeySchedule.advance(
			provider, initSecret: core.epoch.initSecret, commitSecret: commitSecret,
			pskSecret: pskSecret, groupContext: try newContext.mlsEncoded())
		return try MLS.Framing.confirmationTag(
			provider, confirmationKey: newEpoch.confirmationKey,
			confirmedTranscriptHash: confirmedTranscriptHash)
	}

	private enum TestCheckError: Error, Equatable {
		case rejected
	}

	private static func expectInvalidPublicKey(
		sourceLocation: SourceLocation = #_sourceLocation,
		_ body: () throws -> Void
	) {
		do {
			try body()
			Issue.record(
				"expected MLS.CryptoError.invalidPublicKey, got no error",
				sourceLocation: sourceLocation)
		} catch MLS.CryptoError.invalidPublicKey {
			// expected
		} catch {
			Issue.record(
				"expected MLS.CryptoError.invalidPublicKey, got \(error)",
				sourceLocation: sourceLocation)
		}
	}

	// MARK: Update proposals

	/// An Update's key is validated after its signature verifies, so a bad
	/// signature is reported ahead of a bad key.
	@Test func updateKeyIsValidatedAfterSignature() throws {
		let tree = try syntheticTree(["a", "b"].map { syntheticLeaf($0) })
		let badKey = MLS.HpkePublicKey(Data("b2".utf8))
		let spy = SpyKeyProvider(rejectedKeys: [badKey])
		let leaf = syntheticLeaf("b2", source: .update, signedLeafIndex: 9)
		#expect(throws: SyntheticError.badLeafSignature) {
			try SyntheticProjection.validateProposalList(
				[(.update(leaf), .member(index(1)))], committer: index(0),
				tree: tree, memberViews: try syntheticMembers(of: tree),
				groupContext: groupContext(), groupRequirements: nil,
				currentTime: nil,
				provider: spy)
		}
		#expect(spy.validatedKeys.isEmpty)
	}

	@Test func updateWithInvalidKeyIsRejected() throws {
		let tree = try syntheticTree(["a", "b"].map { syntheticLeaf($0) })
		let badKey = MLS.HpkePublicKey(Data("b2".utf8))
		let spy = SpyKeyProvider(rejectedKeys: [badKey])
		let leaf = syntheticLeaf("b2", source: .update, signedLeafIndex: 1)
		Self.expectInvalidPublicKey {
			_ = try SyntheticProjection.validateProposalList(
				[(.update(leaf), .member(index(1)))], committer: index(0),
				tree: tree, memberViews: try syntheticMembers(of: tree),
				groupContext: groupContext(), groupRequirements: nil,
				currentTime: nil,
				provider: spy)
		}
		#expect(spy.validatedKeys == [badKey])
	}

	/// The key check precedes §7.3 leaf policy, so a bad key is reported ahead
	/// of a policy violation.
	@Test func updateKeyIsValidatedBeforePolicy() throws {
		let tree = try syntheticTree(["a", "b"].map { syntheticLeaf($0) })
		let reusedKey = MLS.HpkePublicKey(Data("b".utf8))
		let spy = SpyKeyProvider(rejectedKeys: [reusedKey])
		let leaf = syntheticLeaf("b", source: .update, signedLeafIndex: 1)
		Self.expectInvalidPublicKey {
			_ = try SyntheticProjection.validateProposalList(
				[(.update(leaf), .member(index(1)))], committer: index(0),
				tree: tree, memberViews: try syntheticMembers(of: tree),
				groupContext: groupContext(), groupRequirements: nil,
				currentTime: nil,
				provider: spy)
		}
		#expect(spy.validatedKeys == [reusedKey])
	}

	// MARK: Effects

	/// Effects follow §12.3 application order — update, remove, add — so a
	/// leaf a Remove frees and an Add refills replays correctly.
	@Test func effectsFollowUpdateRemoveAddOrder() throws {
		let p0 = presentation("zero")
		let p1 = presentation("one")
		let p2 = presentation("two")
		let p3old = presentation("three-old")
		let p3new = presentation("three-new")
		let appUpdate = MLS.Extensions.AppDataUpdate(
			componentID: MLS.Extensions.ComponentID(rawValue: 0x0042),
			operation: .update(Data([0x01, 0x02])))
		let customType = MLS.ProposalType(rawValue: 0xF100)
		let customBody = Data([0xAA, 0xBB])
		let effects = MLS.GroupEngine.commitEffects(
			committer: index(0),
			epochAdvanced: .epochAdvanced(from: 1, to: 2, committer: index(0)),
			added: [(leaf: index(1), presentation: p1)],
			updateChanges: [
				(leaf: index(2), old: p2, new: p2),
				(leaf: index(3), old: p3old, new: p3new),
			],
			committerChange: (leaf: index(0), old: p0, new: p0),
			removedLeaves: [index(1)],
			localLeaf: index(0),
			appDataUpdates: [appUpdate],
			customProposals: [(type: customType, body: customBody)])
		#expect(
			effects.events == [
				.epochAdvanced(from: 1, to: 2, committer: index(0)),
				.updated(leaf: index(2)),
				.credentialReplaced(leaf: index(3), old: p3old, new: p3new),
				.updated(leaf: index(0)),
				.removed(leaf: index(1)),
				.added(leaf: index(1), presentation: p1),
				.appDataUpdate(appUpdate),
				.customProposal(type: customType, body: customBody),
			])
	}

	@Test func removedLocalClientEmitsMembershipRemoved() throws {
		let effects = MLS.GroupEngine.commitEffects(
			committer: index(0),
			epochAdvanced: .epochAdvanced(from: 1, to: 2, committer: index(0)),
			added: [], updateChanges: [], committerChange: nil,
			removedLeaves: [index(1), index(2)],
			localLeaf: index(1),
			appDataUpdates: [], customProposals: [])
		#expect(
			effects.events == [
				.epochAdvanced(from: 1, to: 2, committer: index(0)),
				.removed(leaf: index(1)),
				.membershipRemoved(leaf: index(1), committer: index(0)),
				.removed(leaf: index(2)),
			])

		let fullEviction = MLS.GroupEngine.commitEffects(
			committer: index(0),
			epochAdvanced: nil,
			added: [], updateChanges: [], committerChange: nil,
			removedLeaves: [index(1)],
			localLeaf: index(1),
			appDataUpdates: [], customProposals: [])
		#expect(
			fullEviction.events == [
				.removed(leaf: index(1)),
				.membershipRemoved(leaf: index(1), committer: index(0)),
			])
	}

	// MARK: PSKs

	@Test func resumptionPskResolvesFromRetainedEpoch() throws {
		let psk1 = try makeSecret(0x11)
		let psk2 = try makeSecret(0x22)
		let extSecret = try makeSecret(0x33)
		let core = try makeCore(epoch: 3, resumptionPsks: [1: psk1, 2: psk2])

		let resolved = try core.resolvedPsk(
			for: .resumption(
				MLS.ResumptionPSK(
					usage: .application, groupID: syntheticGroupID, epoch: 2),
				nonce: Data()),
			external: { _ in
				Issue.record(
					"external resolver must not be called for resumption PSK")
				return nil
			})
		#expect(resolved == psk2)

		let missing = try core.resolvedPsk(
			for: .resumption(
				MLS.ResumptionPSK(
					usage: .application, groupID: syntheticGroupID, epoch: 0),
				nonce: Data()),
			external: { _ in
				Issue.record(
					"external resolver must not be called for unretained epoch")
				return nil
			})
		#expect(missing == nil)

		let external = try core.resolvedPsk(
			for: .external(pskID: Data("ext".utf8), nonce: Data()),
			external: { _ in extSecret })
		#expect(external == extSecret)
	}

	@Test func resumptionPskRejectsNonApplicationUsage() throws {
		let psk = try makeSecret(0x11)
		let core = try makeCore(epoch: 2, resumptionPsks: [1: psk])
		for usage: MLS.ResumptionPSKUsage in [.reinit, .branch] {
			#expect(throws: MLS.GroupError.unsupportedResumptionUsage) {
				_ = try core.resolvedPsk(
					for: .resumption(
						MLS.ResumptionPSK(
							usage: usage, groupID: syntheticGroupID,
							epoch: 1),
						nonce: Data()),
					external: { _ in psk })
			}
		}
	}

	@Test func resumptionPskRejectsForeignGroup() throws {
		let psk = try makeSecret(0x11)
		let core = try makeCore(epoch: 2, resumptionPsks: [1: psk])
		#expect(throws: MLS.GroupError.wrongGroup) {
			_ = try core.resolvedPsk(
				for: .resumption(
					MLS.ResumptionPSK(
						usage: .application, groupID: Data("foreign".utf8),
						epoch: 1),
					nonce: Data()),
				external: { _ in psk })
		}
	}

	// MARK: Keys

	/// §7.5: keys at blanked nodes and on the committer's path are deleted,
	/// and only the member's own path is kept.
	@Test func prunedKeysDropBlankedAndSenderPathNodes() throws {
		// 8-leaf tree: leaf 0's direct path is [1, 3, 7] (own nodes = {0, 1, 3, 7});
		// leaf 2's direct path is [5, 3, 7].
		let leafCount = try MLS.LeafCount(validating: 8)
		let held: [UInt32: MLS.HpkeSecretKey] = [
			0: try makeSecretKey(0x01),
			1: try makeSecretKey(0x02),
			3: try makeSecretKey(0x03),
			5: try makeSecretKey(0x04),
			7: try makeSecretKey(0x05),
		]
		let pruned = MLS.GroupEngine.prunedSecretKeys(
			heldSecretKeys: held, ownLeaf: index(0),
			blankedNodes: [1], senderIndex: index(2), leafCount: leafCount)
		#expect(Set(pruned.keys) == [0])

		// Pathless commit (senderIndex == nil) keeps non-blanked nodes on own path.
		let pathlessPruned = MLS.GroupEngine.prunedSecretKeys(
			heldSecretKeys: held, ownLeaf: index(0),
			blankedNodes: [1], senderIndex: nil, leafCount: leafCount)
		#expect(Set(pathlessPruned.keys) == [0, 3, 7])
	}

	@Test func pathKeyAlreadyInTreeIsRejected() throws {
		var tree = try syntheticTree([syntheticLeaf("a"), syntheticLeaf("b")])
		try tree.setParent(
			1,
			to: MLS.TreeKEM.ParentNode(
				encryptionKey: TagSlot(Data("p1".utf8)), parentHash: Data(),
				unmergedLeaves: []))

		// Collision with a leaf node key.
		#expect(throws: MLS.GroupError.updatePathReusesEncryptionKey) {
			try MLS.GroupEngine.checkUpdatePathKeysAreFresh(
				[TagSlot(Data("b".utf8)), TagSlot(Data("fresh".utf8))], in: tree)
		}
		// Collision with a parent node key.
		#expect(throws: MLS.GroupError.updatePathReusesEncryptionKey) {
			try MLS.GroupEngine.checkUpdatePathKeysAreFresh(
				[TagSlot(Data("fresh".utf8)), TagSlot(Data("p1".utf8))], in: tree)
		}
		// Distinct fresh keys succeed.
		try MLS.GroupEngine.checkUpdatePathKeysAreFresh(
			[TagSlot(Data("fresh1".utf8)), TagSlot(Data("fresh2".utf8))], in: tree)
	}

	@Test func pathKeyRepeatedWithinPathIsRejected() throws {
		let tree = try syntheticTree([syntheticLeaf("a"), syntheticLeaf("b")])
		let repeated = TagSlot(Data("fresh".utf8))
		#expect(throws: MLS.GroupError.updatePathReusesEncryptionKey) {
			try MLS.GroupEngine.checkUpdatePathKeysAreFresh(
				[repeated, repeated], in: tree)
		}
	}

	// MARK: Commits

	/// A pathless commit contributes an all-zero `commit_secret` and advances
	/// to the next epoch once its confirmation tag verifies.
	@Test func pathlessCommitAdvancesEpoch() throws {
		let tree = try syntheticTree([syntheticLeaf("a", at: 0), syntheticLeaf("b", at: 1)])
		let core = try makeCore(tree: tree)
		let localClient = makeLocalClient(0, secretKeys: [0: try makeSecretKey(0x20)])
		let proposals: [(proposal: SyntheticProposal, sender: MLS.Sender)] = [
			(
				.add(
					syntheticKeyPackage(
						syntheticLeaf(
							"c", at: 2,
							credential: .basic(identity: Data("c".utf8))
						))), .member(index(0))
			)
		]
		let provider = SpyKeyProvider()
		let transcriptInput = Data("pathless-add".utf8)
		let tag = try pathlessConfirmationTag(
			core: core, proposals: proposals, committer: index(0),
			confirmedTranscriptHashInput: transcriptInput, provider: provider)
		let input = MLS.GroupEngine.CommitInput<SyntheticProjection>(
			committer: index(0), proposals: proposals, path: nil,
			confirmedTranscriptHashInput: transcriptInput, confirmationTag: tag)

		let validated = try core.validatedCommit(
			input, localClient: localClient, psk: { _ in nil }, currentTime: nil,
			provider: provider)
		#expect(
			validated.effects.events == [
				.epochAdvanced(from: 1, to: 2, committer: index(0)),
				.added(leaf: index(2), presentation: presentation("c")),
			])
		let delta = validated.takeDelta()
		#expect(delta.base == core.context)
		#expect(delta.newContext.epoch == 2)
		#expect(delta.newTree.leaf(at: index(2)) != nil)
		let evicted = delta.removesMember
		#expect(!evicted)

		let next = try delta.apply(onto: core, localClient: localClient)
		#expect(next.core.context.epoch == 2)
		#expect(next.localClient.leafIndex == index(0))
	}

	/// A pathless commit changes no key on the committer's path, so a receiver
	/// keeps every secret key it held, including the parent node it shares with
	/// the committer.
	@Test func pathlessCommitKeepsReceiversKeys() throws {
		let tree = try syntheticTree([syntheticLeaf("a", at: 0), syntheticLeaf("b", at: 1)])
		let core = try makeCore(tree: tree)
		let localClient = makeLocalClient(
			1, secretKeys: [2: try makeSecretKey(0x21), 1: try makeSecretKey(0x22)])
		let proposals: [(proposal: SyntheticProposal, sender: MLS.Sender)] = [
			(
				.add(
					syntheticKeyPackage(
						syntheticLeaf(
							"c", at: 2,
							credential: .basic(identity: Data("c".utf8))
						))), .member(index(0))
			)
		]
		let provider = SpyKeyProvider()
		let transcriptInput = Data("pathless-keeps-keys".utf8)
		let tag = try pathlessConfirmationTag(
			core: core, proposals: proposals, committer: index(0),
			confirmedTranscriptHashInput: transcriptInput, provider: provider)
		let input = MLS.GroupEngine.CommitInput<SyntheticProjection>(
			committer: index(0), proposals: proposals, path: nil,
			confirmedTranscriptHashInput: transcriptInput, confirmationTag: tag)

		let validated = try core.validatedCommit(
			input, localClient: localClient, psk: { _ in nil }, currentTime: nil,
			provider: provider)
		let next = try validated.takeDelta().apply(onto: core, localClient: localClient)
		#expect(Set(next.localClient.secretKeys.keys) == [1, 2])
	}

	/// §12.4: an empty commit requires a path.
	@Test func emptyCommitWithoutPathIsRejected() throws {
		let tree = try syntheticTree([syntheticLeaf("a", at: 0), syntheticLeaf("b", at: 1)])
		let core = try makeCore(tree: tree)
		let localClient = makeLocalClient(1)
		let input = MLS.GroupEngine.CommitInput<SyntheticProjection>(
			committer: index(0), proposals: [], path: nil,
			confirmedTranscriptHashInput: Data("empty".utf8),
			confirmationTag: MLS.ConfirmationTag(Data(repeating: 0, count: 32)))
		#expect(throws: MLS.GroupError.pathRequired) {
			_ = try core.validatedCommit(
				input, localClient: localClient, psk: { _ in nil },
				currentTime: nil,
				provider: SpyKeyProvider())
		}
	}

	@Test func pathlessRemoveIsRejected() throws {
		let tree = try syntheticTree([syntheticLeaf("a", at: 0), syntheticLeaf("b", at: 1)])
		let core = try makeCore(tree: tree)
		let localClient = makeLocalClient(0)
		let input = MLS.GroupEngine.CommitInput<SyntheticProjection>(
			committer: index(0), proposals: [(.remove(index(1)), .member(index(0)))],
			path: nil, confirmedTranscriptHashInput: Data("remove".utf8),
			confirmationTag: MLS.ConfirmationTag(Data(repeating: 0, count: 32)))
		#expect(throws: MLS.GroupError.pathRequired) {
			_ = try core.validatedCommit(
				input, localClient: localClient, psk: { _ in nil },
				currentTime: nil,
				provider: SpyKeyProvider())
		}
	}

	@Test func reInitIsRejected() throws {
		let tree = try syntheticTree([syntheticLeaf("a", at: 0), syntheticLeaf("b", at: 1)])
		let core = try makeCore(tree: tree)
		let localClient = makeLocalClient(1)
		let input = MLS.GroupEngine.CommitInput<SyntheticProjection>(
			committer: index(0), proposals: [(.reInit, .member(index(0)))], path: nil,
			confirmedTranscriptHashInput: Data("reinit".utf8),
			confirmationTag: MLS.ConfirmationTag(Data(repeating: 0, count: 32)))
		#expect(throws: MLS.GroupError.unsupportedReInit) {
			_ = try core.validatedCommit(
				input, localClient: localClient, psk: { _ in nil },
				currentTime: nil,
				provider: SpyKeyProvider())
		}
	}

	@Test func unresolvedPskIsRejected() throws {
		let tree = try syntheticTree([syntheticLeaf("a", at: 0), syntheticLeaf("b", at: 1)])
		let core = try makeCore(tree: tree)
		let localClient = makeLocalClient(1)
		let provider = SpyKeyProvider()
		let pskID = MLS.PreSharedKeyIdentifier.external(
			pskID: Data("missing".utf8),
			nonce: Data(repeating: 0x05, count: provider.hashSize))
		let input = MLS.GroupEngine.CommitInput<SyntheticProjection>(
			committer: index(0),
			proposals: [(.preSharedKey(pskID), .member(index(0)))],
			path: nil, confirmedTranscriptHashInput: Data("psk".utf8),
			confirmationTag: MLS.ConfirmationTag(Data(repeating: 0, count: 32)))
		#expect(throws: MLS.GroupError.unresolvedPreSharedKey) {
			_ = try core.validatedCommit(
				input, localClient: localClient, psk: { _ in nil },
				currentTime: nil,
				provider: provider)
		}
	}

	@Test func customProposalBodyIsReported() throws {
		let customType = MLS.ProposalType(rawValue: 0xF100)
		let tree = try syntheticTree([
			syntheticLeaf("a", at: 0, capabilityProposals: [customType]),
			syntheticLeaf("b", at: 1, capabilityProposals: [customType]),
		])
		let core = try makeCore(tree: tree)
		let localClient = makeLocalClient(1, secretKeys: [2: try makeSecretKey(0x21)])
		let customBody = Data([0xCA, 0xFE, 0xBA, 0xBE])
		let proposals: [(proposal: SyntheticProposal, sender: MLS.Sender)] = [
			(.opaque(customType, body: customBody), .member(index(0)))
		]
		let provider = SpyKeyProvider()
		let transcriptInput = Data("custom".utf8)
		let tag = try pathlessConfirmationTag(
			core: core, proposals: proposals, committer: index(0),
			confirmedTranscriptHashInput: transcriptInput, provider: provider)
		let input = MLS.GroupEngine.CommitInput<SyntheticProjection>(
			committer: index(0), proposals: proposals, path: nil,
			confirmedTranscriptHashInput: transcriptInput, confirmationTag: tag)

		let validated = try core.validatedCommit(
			input, localClient: localClient, psk: { _ in nil }, currentTime: nil,
			provider: provider)
		#expect(
			validated.effects.events == [
				.epochAdvanced(from: 1, to: 2, committer: index(0)),
				.customProposal(type: customType, body: customBody),
			])
	}

	/// A commit removing the local membership yields a terminal delta whose
	/// effects report only the removals.
	@Test func fullEvictionYieldsTerminalDelta() throws {
		let tree = try syntheticTree([syntheticLeaf("a", at: 0), syntheticLeaf("b", at: 1)])
		let core = try makeCore(
			tree: tree,
			resumptionPsks: [1: try makeSecret(0x44)],
			messageSecrets: [1: try makeMessageSecrets(epoch: 1, leafCount: 2)])
		let localClient = makeLocalClient(1)
		let dummyPathLeaf = syntheticLeaf(
			"a-next", sigKey: "a-next", at: 0, source: .commit(parentHash: Data()))
		let input = MLS.GroupEngine.CommitInput<SyntheticProjection>(
			committer: index(0),
			proposals: [
				(.remove(index(1)), .member(index(0))),
				(
					.add(syntheticKeyPackage(syntheticLeaf("c", at: 2))),
					.member(index(0))
				),
			],
			path: (leaf: dummyPathLeaf, nodes: []),
			confirmedTranscriptHashInput: Data("evict".utf8),
			confirmationTag: MLS.ConfirmationTag(Data(repeating: 0xFF, count: 32)))

		let validated = try core.validatedCommit(
			input, localClient: localClient, psk: { _ in nil }, currentTime: nil,
			provider: SpyKeyProvider())
		#expect(
			validated.effects.events == [
				.removed(leaf: index(1)),
				.membershipRemoved(leaf: index(1), committer: index(0)),
			])
		let delta = validated.takeDelta()
		let evicted = delta.removesMember
		#expect(evicted)
		#expect(delta.newContext == core.context)

		let next = try delta.apply(onto: core, localClient: localClient)
		#expect(next.core.context == core.context)
		#expect(next.localClient.leafIndex == index(1))
	}

	@Test func confirmationTagMismatchIsRejected() throws {
		let tree = try syntheticTree([syntheticLeaf("a", at: 0), syntheticLeaf("b", at: 1)])
		let core = try makeCore(tree: tree)
		let localClient = makeLocalClient(0, secretKeys: [0: try makeSecretKey(0x20)])
		let proposals: [(proposal: SyntheticProposal, sender: MLS.Sender)] = [
			(.add(syntheticKeyPackage(syntheticLeaf("c", at: 2))), .member(index(0)))
		]
		let provider = SpyKeyProvider()
		let transcriptInput = Data("bad-tag".utf8)
		var tagBytes = try pathlessConfirmationTag(
			core: core, proposals: proposals, committer: index(0),
			confirmedTranscriptHashInput: transcriptInput, provider: provider
		).data
		tagBytes[0] ^= 0xFF
		let input = MLS.GroupEngine.CommitInput<SyntheticProjection>(
			committer: index(0), proposals: proposals, path: nil,
			confirmedTranscriptHashInput: transcriptInput,
			confirmationTag: MLS.ConfirmationTag(tagBytes))

		#expect(throws: MLS.GroupError.confirmationTagMismatch) {
			_ = try core.validatedCommit(
				input, localClient: localClient, psk: { _ in nil },
				currentTime: nil,
				provider: provider,
				postCommitCheck: { _, _ in
					Issue.record(
						"postCommitCheck must not run on confirmationTag mismatch"
					)
					throw TestCheckError.rejected
				})
		}
	}

	@Test func postCommitCheckFailureRejectsCommit() throws {
		let tree = try syntheticTree([syntheticLeaf("a", at: 0), syntheticLeaf("b", at: 1)])
		let core = try makeCore(tree: tree)
		let localClient = makeLocalClient(0, secretKeys: [0: try makeSecretKey(0x20)])
		let proposals: [(proposal: SyntheticProposal, sender: MLS.Sender)] = [
			(.add(syntheticKeyPackage(syntheticLeaf("c", at: 2))), .member(index(0)))
		]
		let provider = SpyKeyProvider()
		let transcriptInput = Data("post-check".utf8)
		let tag = try pathlessConfirmationTag(
			core: core, proposals: proposals, committer: index(0),
			confirmedTranscriptHashInput: transcriptInput, provider: provider)
		let input = MLS.GroupEngine.CommitInput<SyntheticProjection>(
			committer: index(0), proposals: proposals, path: nil,
			confirmedTranscriptHashInput: transcriptInput, confirmationTag: tag)

		var checkCalled = false
		#expect(throws: TestCheckError.rejected) {
			_ = try core.validatedCommit(
				input, localClient: localClient, psk: { _ in nil },
				currentTime: nil,
				provider: provider,
				postCommitCheck: { newContext, newTree in
					checkCalled = true
					#expect(newContext.epoch == 2)
					#expect(newTree.leaf(at: self.index(2)) != nil)
					throw TestCheckError.rejected
				})
		}
		#expect(checkCalled)
	}

	@Test func postCommitCheckSkippedOnFullEviction() throws {
		let tree = try syntheticTree([syntheticLeaf("a", at: 0), syntheticLeaf("b", at: 1)])
		let core = try makeCore(
			tree: tree,
			resumptionPsks: [1: try makeSecret(0x44)],
			messageSecrets: [1: try makeMessageSecrets(epoch: 1, leafCount: 2)])
		let localClient = makeLocalClient(1)
		let dummyPathLeaf = syntheticLeaf(
			"a-next", sigKey: "a-next", at: 0, source: .commit(parentHash: Data()))
		let input = MLS.GroupEngine.CommitInput<SyntheticProjection>(
			committer: index(0), proposals: [(.remove(index(1)), .member(index(0)))],
			path: (leaf: dummyPathLeaf, nodes: []),
			confirmedTranscriptHashInput: Data("evict-skip".utf8),
			confirmationTag: MLS.ConfirmationTag(Data(repeating: 0xFF, count: 32)))

		let validated = try core.validatedCommit(
			input, localClient: localClient, psk: { _ in nil }, currentTime: nil,
			provider: SpyKeyProvider(),
			postCommitCheck: { _, _ in
				Issue.record("postCommitCheck must not run on full eviction")
				throw TestCheckError.rejected
			})
		let evicted = validated.takeDelta().removesMember
		#expect(evicted)
	}

	/// A path's keys are validated after the freshness check, so a reused
	/// key is reported ahead of an invalid one.
	@Test func pathKeyValidationFollowsFreshness() throws {
		let tree = try syntheticTree([syntheticLeaf("a", at: 0), syntheticLeaf("b", at: 1)])
		let core = try makeCore(tree: tree)
		let localClient = makeLocalClient(1, secretKeys: [2: try makeSecretKey(0x21)])
		let reusedKey = MLS.HpkePublicKey(Data("b".utf8))
		let spy = SpyKeyProvider(rejectedKeys: [reusedKey])
		let pathLeaf = syntheticLeaf(
			"b", sigKey: "a-next", at: 0, source: .commit(parentHash: Data()))
		let input = MLS.GroupEngine.CommitInput<SyntheticProjection>(
			committer: index(0), proposals: [],
			path: (
				leaf: pathLeaf,
				nodes: [
					(
						node: MLS.TreeKEM.PathNode(
							encryptionKey: TagSlot(
								Data("fresh-parent".utf8)),
							encryptedPathSecrets: []),
						publicKey: Optional(
							MLS.HpkePublicKey(Data("fresh-parent".utf8))
						)
					)
				]
			),
			confirmedTranscriptHashInput: Data("freshness".utf8),
			confirmationTag: MLS.ConfirmationTag(Data(repeating: 0, count: 32)))

		#expect(throws: MLS.GroupError.updatePathReusesEncryptionKey) {
			_ = try core.validatedCommit(
				input, localClient: localClient, psk: { _ in nil },
				currentTime: nil,
				provider: spy)
		}
		#expect(spy.validatedKeys.isEmpty)
	}

	/// The path leaf's §7.3 policy runs against the members other than the
	/// committer, whose old leaf is being replaced: its capabilities must not
	/// reject the new leaf's credential type.
	@Test func pathLeafPolicyRosterExcludesCommitter() throws {
		let x509 = MLS.CredentialType(.x509)
		let committerOld = syntheticLeaf("a", at: 0)
		let other = syntheticLeaf(
			"b", at: 1, credentials: [MLS.CredentialType(.basic), x509])
		let core = try makeCore(tree: try syntheticTree([committerOld, other]))
		let localClient = makeLocalClient(1, secretKeys: [2: try makeSecretKey(0x21)])
		let pathLeaf = syntheticLeaf(
			"a-next", at: 0, credential: .other(type: x509, data: Data("cert".utf8)),
			credentials: [MLS.CredentialType(.basic), x509],
			source: .commit(parentHash: Data()))
		// A nodeless path reaches `applyUpdatePath` and fails there, after policy.
		let input = MLS.GroupEngine.CommitInput<SyntheticProjection>(
			committer: index(0), proposals: [],
			path: (leaf: pathLeaf, nodes: []),
			confirmedTranscriptHashInput: Data("roster".utf8),
			confirmationTag: MLS.ConfirmationTag(Data(repeating: 0, count: 32)))

		#expect(throws: MLS.TreeKEM.TreeError.wrongPathNodeCount(expected: 1, actual: 0)) {
			_ = try core.validatedCommit(
				input, localClient: localClient, psk: { _ in nil },
				currentTime: nil, provider: SpyKeyProvider())
		}
	}

	@Test func pathLeafPolicyRosterIncludesSameCommitAdds() throws {
		let basic = MLS.CredentialType(.basic)
		let x509 = MLS.CredentialType(.x509)
		let certificate = MLS.Credential.other(type: x509, data: Data("cert".utf8))
		let core = try makeCore(
			tree: try syntheticTree([
				syntheticLeaf("a", at: 0, credentials: [basic, x509]),
				syntheticLeaf("b", at: 1, credentials: [basic, x509]),
			]))

		let unsupportedByAdded = try commitError(
			from: core, adding: syntheticLeaf("c", at: 2),
			pathLeaf: syntheticLeaf(
				"a-next", at: 0, credential: certificate,
				credentials: [basic, x509], source: .commit(parentHash: Data())))
		#expect(unsupportedByAdded == .credentialTypeUnsupportedByMember)

		let addedUnsupportedByLeaf = try commitError(
			from: core,
			adding: syntheticLeaf(
				"c", at: 2, credential: certificate, credentials: [basic, x509]),
			pathLeaf: syntheticLeaf(
				"a-next", at: 0, source: .commit(parentHash: Data())))
		#expect(addedUnsupportedByLeaf == .memberCredentialUnsupportedByLeaf)
	}

	@Test func pathKeyReusingSameCommitAddKeyIsRejected() throws {
		let core = try makeCore(
			tree: try syntheticTree([
				syntheticLeaf("a", at: 0), syntheticLeaf("b", at: 1),
			]))
		let error = try commitError(
			from: core, adding: syntheticLeaf("c", at: 2),
			pathLeaf: syntheticLeaf(
				"c", sigKey: "a-next", at: 0, source: .commit(parentHash: Data())))
		#expect(error == .updatePathReusesEncryptionKey)
	}

	private func commitError(
		from core: MLS.GroupEngine.Core<SyntheticProjection>,
		adding added: SyntheticLeaf, pathLeaf: SyntheticLeaf
	) throws -> MLS.GroupError? {
		let input = MLS.GroupEngine.CommitInput<SyntheticProjection>(
			committer: index(0),
			proposals: [(.add(syntheticKeyPackage(added)), .member(index(0)))],
			path: (leaf: pathLeaf, nodes: []),
			confirmedTranscriptHashInput: Data("same-commit-add".utf8),
			confirmationTag: MLS.ConfirmationTag(Data(repeating: 0, count: 32)))
		let localClient = makeLocalClient(1, secretKeys: [2: try makeSecretKey(0x21)])
		return #expect(throws: MLS.GroupError.self) {
			_ = try core.validatedCommit(
				input, localClient: localClient, psk: { _ in nil },
				currentTime: nil, provider: SpyKeyProvider())
		}
	}

	/// A path's keys are validated before the path is merged, so an invalid
	/// key is reported ahead of a malformed path.
	@Test func pathKeyValidationPrecedesMerge() throws {
		let tree = try syntheticTree([syntheticLeaf("a", at: 0), syntheticLeaf("b", at: 1)])
		let core = try makeCore(tree: tree)
		let localClient = makeLocalClient(1, secretKeys: [2: try makeSecretKey(0x21)])
		let badKey = MLS.HpkePublicKey(Data("fresh-bad".utf8))
		let spy = SpyKeyProvider(rejectedKeys: [badKey])
		let pathLeaf = syntheticLeaf(
			"fresh-bad", sigKey: "a-next", at: 0, source: .commit(parentHash: Data()))
		// Deliberately wrong path-node count (0 instead of 1) so `applyUpdatePath`
		// would fail if reached before `validateHpkePublicKey`.
		let input = MLS.GroupEngine.CommitInput<SyntheticProjection>(
			committer: index(0), proposals: [],
			path: (leaf: pathLeaf, nodes: []),
			confirmedTranscriptHashInput: Data("precedes-merge".utf8),
			confirmationTag: MLS.ConfirmationTag(Data(repeating: 0, count: 32)))

		Self.expectInvalidPublicKey {
			_ = try core.validatedCommit(
				input, localClient: localClient, psk: { _ in nil },
				currentTime: nil,
				provider: spy)
		}
		#expect(spy.validatedKeys == [badKey])
	}

	/// Post-merge signature-key sweep runs against the post-proposal roster:
	/// removing a member frees its signature key for the committer's path leaf.
	@Test func pathLeafMayReuseSignatureKeyOfRemovedMember() throws {
		let provider = SpyKeyProvider()
		let k0 = try provider.hpkeGenerateKeyPair()
		let k1 = try provider.hpkeGenerateKeyPair()
		let k2 = try provider.hpkeGenerateKeyPair()
		var leaf0 = syntheticLeaf("a", at: 0)
		leaf0.view.encryptionKey = TagSlot(k0.1.data)
		var leaf1 = syntheticLeaf("b", at: 1)
		leaf1.view.encryptionKey = TagSlot(k1.1.data)
		var leaf2 = syntheticLeaf("c", at: 2)
		leaf2.view.encryptionKey = TagSlot(k2.1.data)
		let core = try makeCore(tree: try syntheticTree([leaf0, leaf1, leaf2]))
		let m0 = makeLocalClient(0, secretKeys: [0: k0.0])
		let m2 = makeLocalClient(2, secretKeys: [4: k2.0])

		let newLeafKey = try provider.hpkeGenerateKeyPair()
		var capturedLeaf: SyntheticLeaf?
		var capturedNodes: [MLS.TreeKEM.PathNode<MLS.HpkePublicKey>] = []
		let transcriptInput = Data("remove-and-reuse".utf8)
		let constructed = try core.constructedCommit(
			proposals: [(.remove(index(1)), .member(index(0)))],
			pathRandomness: (
				firstPathSecret: try SecretBytes(bytes: provider.randomBytes(32)),
				leafKey: newLeafKey.1,
				leafSecretKey: newLeafKey.0
			),
			requiresPath: false,
			localClient: m0,
			psk: { _ in nil },
			currentTime: nil,
			provider: provider,
			keyFor: { _, slot in MLS.HpkePublicKey(slot.tag) },
			signLeaf: { parentHash, _, _ in
				var leaf = syntheticLeaf(
					"a-next", sigKey: "b", at: 0,
					source: .commit(parentHash: parentHash))
				leaf.view.encryptionKey = TagSlot(newLeafKey.1.data)
				return leaf
			},
			frame: { path in
				capturedLeaf = path?.leaf
				capturedNodes = path?.nodes ?? []
				return transcriptInput
			})
		let pathNodes = capturedNodes.map {
			(
				node: MLS.TreeKEM.PathNode(
					encryptionKey: TagSlot($0.encryptionKey.data),
					encryptedPathSecrets: $0.encryptedPathSecrets),
				publicKey: Optional($0.encryptionKey)
			)
		}
		let input = MLS.GroupEngine.CommitInput<SyntheticProjection>(
			committer: index(0),
			proposals: [(.remove(index(1)), .member(index(0)))],
			path: (leaf: try #require(capturedLeaf), nodes: pathNodes),
			confirmedTranscriptHashInput: transcriptInput,
			confirmationTag: constructed.confirmationTag)

		let validated = try core.validatedCommit(
			input, localClient: m2, psk: { _ in nil }, currentTime: nil,
			provider: provider)
		#expect(validated.takeDelta().newContext.epoch == 2)
	}

	/// Post-merge signature-key sweep runs against the post-proposal roster:
	/// a same-commit Add whose signature key collides with the path leaf is
	/// rejected with `duplicateSignatureKey`.
	@Test func pathLeafCollidingWithSameCommitAddIsRejected() throws {
		let provider = SpyKeyProvider()
		let k0 = try provider.hpkeGenerateKeyPair()
		let k1 = try provider.hpkeGenerateKeyPair()
		var leaf0 = syntheticLeaf("a", at: 0)
		leaf0.view.encryptionKey = TagSlot(k0.1.data)
		var leaf1 = syntheticLeaf("b", at: 1)
		leaf1.view.encryptionKey = TagSlot(k1.1.data)
		let core = try makeCore(tree: try syntheticTree([leaf0, leaf1]))
		let m0 = makeLocalClient(0, secretKeys: [0: k0.0])
		let m1 = makeLocalClient(1, secretKeys: [2: k1.0])

		let addLeaf = syntheticLeaf("c", at: 2)
		let proposals: [(proposal: SyntheticProposal, sender: MLS.Sender)] = [
			(.add(syntheticKeyPackage(addLeaf)), .newMemberCommit)
		]
		let newLeafKey = try provider.hpkeGenerateKeyPair()
		var capturedLeaf: SyntheticLeaf?
		var capturedNodes: [MLS.TreeKEM.PathNode<MLS.HpkePublicKey>] = []
		let transcriptInput = Data("add-collision".utf8)
		let constructed = try core.constructedCommit(
			proposals: proposals,
			pathRandomness: (
				firstPathSecret: try SecretBytes(bytes: provider.randomBytes(32)),
				leafKey: newLeafKey.1,
				leafSecretKey: newLeafKey.0
			),
			requiresPath: false,
			localClient: m0,
			psk: { _ in nil },
			currentTime: nil,
			provider: provider,
			keyFor: { _, slot in MLS.HpkePublicKey(slot.tag) },
			signLeaf: { parentHash, _, _ in
				var leaf = syntheticLeaf(
					"a-next", sigKey: "c", at: 0,
					source: .commit(parentHash: parentHash))
				leaf.view.encryptionKey = TagSlot(newLeafKey.1.data)
				return leaf
			},
			frame: { path in
				capturedLeaf = path?.leaf
				capturedNodes = path?.nodes ?? []
				return transcriptInput
			})
		let pathNodes = capturedNodes.map {
			(
				node: MLS.TreeKEM.PathNode(
					encryptionKey: TagSlot($0.encryptionKey.data),
					encryptedPathSecrets: $0.encryptedPathSecrets),
				publicKey: Optional($0.encryptionKey)
			)
		}
		let input = MLS.GroupEngine.CommitInput<SyntheticProjection>(
			committer: index(0),
			proposals: proposals,
			path: (leaf: try #require(capturedLeaf), nodes: pathNodes),
			confirmedTranscriptHashInput: transcriptInput,
			confirmationTag: constructed.confirmationTag)

		#expect(throws: MLS.GroupError.duplicateSignatureKey(leaf: index(2))) {
			_ = try core.validatedCommit(
				input, localClient: m1, psk: { _ in nil }, currentTime: nil,
				provider: provider)
		}
	}
}
