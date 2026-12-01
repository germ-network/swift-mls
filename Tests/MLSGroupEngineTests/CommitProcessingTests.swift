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
		resumptionPsks: [UInt64: SecretBytes] = [:]
	) throws -> MLS.GroupEngine.Core<SyntheticProjection> {
		let resolvedTree = try tree ?? syntheticTree([syntheticLeaf("a", at: 0)])
		let epochSecrets = MLS.EpochSecrets(
			restoringInitSecret: try makeSecret(0x01),
			exporterSecret: try makeSecret(0x02),
			epochAuthenticator: Data(repeating: 0x03, count: 32),
			membershipKey: try makeSecret(0x04))
		return MLS.GroupEngine.Core(
			context: groupContext(epoch: epoch), tree: resolvedTree,
			interimTranscriptHash: Data(), epoch: epochSecrets,
			resumptionPsks: resumptionPsks)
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
				tree: tree,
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
				tree: tree,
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
				tree: tree,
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
			localMembershipLeaves: [index(0)],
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

	@Test func removedLocalMembershipEmitsMembershipRemoved() throws {
		let effects = MLS.GroupEngine.commitEffects(
			committer: index(0),
			epochAdvanced: .epochAdvanced(from: 1, to: 2, committer: index(0)),
			added: [], updateChanges: [], committerChange: nil,
			removedLeaves: [index(1), index(2)],
			localMembershipLeaves: [index(0), index(1)],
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
			localMembershipLeaves: [index(1)],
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
