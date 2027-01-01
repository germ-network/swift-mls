import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSGroupEngine
import MLSKeySchedule
import MLSSecretTree
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes
import Testing

/// Applying an epoch delta over a profile that is not RFC 9420.
@Suite struct EpochDeltaTests {
	private typealias Projection = SyntheticProjection

	private func makeContext(
		epoch: UInt64, treeHash: Data = Data([0xAA]),
		confirmedTranscriptHash: Data = Data([0xBB])
	) -> MLS.GroupContext {
		MLS.GroupContext(
			version: .mls10, cipherSuite: .curve25519Aes128, groupID: syntheticGroupID,
			epoch: epoch, treeHash: treeHash,
			confirmedTranscriptHash: confirmedTranscriptHash, extensions: [])
	}

	private func makeEpochSecrets(seed: UInt8) throws -> MLS.EpochSecrets {
		MLS.EpochSecrets(
			restoringInitSecret: try SecretBytes(
				bytes: Data(repeating: seed, count: 32)),
			exporterSecret: try SecretBytes(
				bytes: Data(repeating: seed &+ 1, count: 32)),
			epochAuthenticator: Data(repeating: seed &+ 2, count: 32),
			membershipKey: try SecretBytes(bytes: Data(repeating: seed &+ 3, count: 32))
		)
	}

	private func makeMessageStore(epoch: UInt64, tag: UInt8) throws
		-> MLS.GroupEngine.MessageSecrets
	{
		try MLS.GroupEngine.MessageSecrets(
			groupContext: makeContext(epoch: epoch),
			senderDataSecret: SecretBytes(bytes: Data(repeating: tag, count: 32)),
			signatureKeys: [:],
			tree: MLS.SecretTree.ConsumingSecretTree(
				encryptionSecret: Data(repeating: tag &+ 1, count: 32),
				leafCount: MLS.LeafCount(validating: 2)))
	}

	private func makeHpkeSecret(tag: UInt8) throws -> MLS.HpkeSecretKey {
		try MLS.HpkeSecretKey(Data(repeating: tag, count: 32))
	}

	private func makeLocalClient(
		leaf: UInt32, keyTag: UInt8 = 0x10,
		pendingUpdate: (
			epoch: UInt64, node: UInt32,
			updates: [(publicKey: MLS.HpkePublicKey, secret: MLS.HpkeSecretKey)]
		)? = nil,
		ownSend: MLS.LocalClient.OwnSendState = MLS.LocalClient.OwnSendState(epoch: 2)
	) throws -> MLS.LocalClient {
		MLS.LocalClient(
			leafIndex: MLS.LeafIndex(value: leaf),
			secretKeys: [2 * leaf: try makeHpkeSecret(tag: keyTag)],
			pendingUpdate: pendingUpdate,
			ownSend: ownSend)
	}

	private func makeCore(
		context: MLS.GroupContext? = nil,
		tree: MLS.TreeKEM.RatchetTree<TagSlot>? = nil,
		interimTranscriptHash: Data = Data([0x11]),
		epoch: MLS.EpochSecrets? = nil,
		retention: MLS.RetentionPolicy = MLS.RetentionPolicy(),
		resumptionPsks: [UInt64: SecretBytes] = [:],
		messageSecrets: [UInt64: MLS.GroupEngine.MessageSecrets] = [:],
		exporterTrees: [UInt64: MLS.Extensions.ExporterTree] = [:]
	) throws -> MLS.GroupEngine.Core<Projection> {
		let resolvedContext = context ?? makeContext(epoch: 2)
		let resolvedTree = try tree ?? syntheticTree([syntheticLeaf("a", at: 0)])
		let resolvedEpoch = try epoch ?? makeEpochSecrets(seed: 0x01)
		return MLS.GroupEngine.Core<Projection>(
			context: resolvedContext, tree: resolvedTree,
			memberViews: try syntheticMembers(of: resolvedTree),
			interimTranscriptHash: interimTranscriptHash, epoch: resolvedEpoch,
			retention: retention, resumptionPsks: resumptionPsks,
			messageSecrets: messageSecrets, exporterTrees: exporterTrees)
	}

	private func makeDelta(
		base: MLS.GroupContext? = nil,
		baseLeaf: MLS.LeafIndex = MLS.LeafIndex(value: 0),
		newContext: MLS.GroupContext? = nil,
		newTree: MLS.TreeKEM.RatchetTree<TagSlot>? = nil,
		newEpoch: MLS.EpochSecrets? = nil,
		newSecretKeys: [UInt32: MLS.HpkeSecretKey]? = nil,
		newInterimTranscriptHash: Data = Data([0x22]),
		newMessageStore: MLS.GroupEngine.MessageSecrets? = nil,
		newExporterTree: MLS.Extensions.ExporterTree? = nil,
		newResumptionPsk: SecretBytes? = nil,
		removesMember: Bool = false
	) throws -> MLS.GroupEngine.EpochDelta<Projection> {
		let resolvedBase = base ?? makeContext(epoch: 2)
		let resolvedNewContext = newContext ?? makeContext(epoch: resolvedBase.epoch + 1)
		let resolvedNewTree = try newTree ?? syntheticTree([syntheticLeaf("b", at: 0)])
		let resolvedNewEpoch = try newEpoch ?? makeEpochSecrets(seed: 0x20)
		let resolvedKeys: [UInt32: MLS.HpkeSecretKey]
		if let newSecretKeys {
			resolvedKeys = newSecretKeys
		} else {
			resolvedKeys = [
				2 * baseLeaf.value: try makeHpkeSecret(
					tag: UInt8(0x50 + baseLeaf.value))
			]
		}
		let resolvedStore =
			try newMessageStore
			?? makeMessageStore(epoch: resolvedNewContext.epoch, tag: 0x80)
		let resolvedExporter =
			try newExporterTree
			?? MLS.Extensions.ExporterTree(
				applicationExportSecret: Data(repeating: 0x90, count: 32))
		let resolvedPsk =
			try newResumptionPsk
			?? SecretBytes(bytes: Data(repeating: 0xA0, count: 32))
		return MLS.GroupEngine.EpochDelta<Projection>(
			base: resolvedBase, baseLeaf: baseLeaf,
			newContext: resolvedNewContext, newTree: resolvedNewTree,
			newMemberViews: try syntheticMembers(of: resolvedNewTree),
			newEpoch: resolvedNewEpoch, newSecretKeys: resolvedKeys,
			newInterimTranscriptHash: newInterimTranscriptHash,
			newMessageStore: resolvedStore, newExporterTree: resolvedExporter,
			newResumptionPsk: resolvedPsk, removesMember: removesMember)
	}

	/// A delta applies only onto the context it was validated against.
	@Test
	func applyRejectsStaleBase() throws {
		let core = try makeCore(context: makeContext(epoch: 2))
		let localClient = try makeLocalClient(leaf: 0)

		// Epoch mismatch.
		#expect(throws: MLS.GroupError.staleBase) {
			let delta = try makeDelta(base: makeContext(epoch: 1))
			_ = try delta.apply(onto: core, localClient: localClient)
		}

		// Same epoch, different treeHash — the entire GroupContext must match.
		#expect(throws: MLS.GroupError.staleBase) {
			let delta = try makeDelta(
				base: makeContext(epoch: 2, treeHash: Data([0xFF])))
			_ = try delta.apply(onto: core, localClient: localClient)
		}

		// Same epoch and treeHash, different confirmedTranscriptHash.
		#expect(throws: MLS.GroupError.staleBase) {
			let delta = try makeDelta(
				base: makeContext(epoch: 2, confirmedTranscriptHash: Data([0xEE])))
			_ = try delta.apply(onto: core, localClient: localClient)
		}

		// Stale base is rejected even on an eviction delta.
		#expect(throws: MLS.GroupError.staleBase) {
			let delta = try makeDelta(base: makeContext(epoch: 1), removesMember: true)
			_ = try delta.apply(onto: core, localClient: localClient)
		}

		// When both base context and leaf mismatch, staleBase wins.
		#expect(throws: MLS.GroupError.staleBase) {
			let delta = try makeDelta(
				base: makeContext(epoch: 1), baseLeaf: MLS.LeafIndex(value: 9))
			_ = try delta.apply(onto: core, localClient: localClient)
		}
	}

	/// A delta applies only onto the local client at its base leaf.
	@Test
	func applyRejectsLocalClientMismatch() throws {
		let core = try makeCore()
		let localClient = try makeLocalClient(leaf: 1)

		#expect(throws: MLS.GroupError.localClientMismatch) {
			let delta = try makeDelta(baseLeaf: MLS.LeafIndex(value: 0))
			_ = try delta.apply(onto: core, localClient: localClient)
		}

		// Rejected even on an eviction delta.
		#expect(throws: MLS.GroupError.localClientMismatch) {
			let delta = try makeDelta(
				baseLeaf: MLS.LeafIndex(value: 0), removesMember: true)
			_ = try delta.apply(onto: core, localClient: localClient)
		}
	}

	/// An eviction returns the core and local client unchanged.
	@Test
	func applyLeavesStateUnchangedOnEviction() throws {
		let oldContext = makeContext(epoch: 2, treeHash: Data([0x01]))
		let oldTree = try syntheticTree([syntheticLeaf("old", at: 0)])
		let oldEpoch = try makeEpochSecrets(seed: 0x05)
		let oldPsk = try SecretBytes(bytes: Data(repeating: 0x09, count: 32))
		let oldStore = try makeMessageStore(epoch: 2, tag: 0x0B)
		let oldExporter = try MLS.Extensions.ExporterTree(
			applicationExportSecret: Data(repeating: 0x0C, count: 32))
		let core = try makeCore(
			context: oldContext, tree: oldTree, interimTranscriptHash: Data([0x0D]),
			epoch: oldEpoch, resumptionPsks: [2: oldPsk], messageSecrets: [2: oldStore],
			exporterTrees: [2: oldExporter])

		let chain = MLS.KeySchedule.RatchetChain(
			headGeneration: 4,
			headSecret: try SecretBytes(bytes: Data(repeating: 0x0E, count: 32)))
		var ownSend = MLS.LocalClient.OwnSendState(epoch: 2)
		ownSend.applicationChain = chain
		let pending = (
			epoch: UInt64(2), node: UInt32(0),
			updates: [
				(
					publicKey: MLS.HpkePublicKey(Data([0x01])),
					secret: try makeHpkeSecret(tag: 0x0F)
				)
			]
		)
		let localClient = try makeLocalClient(
			leaf: 0, keyTag: 0x11, pendingUpdate: pending, ownSend: ownSend)

		let delta = try makeDelta(
			base: oldContext,
			newContext: makeContext(epoch: 3, treeHash: Data([0x99])),
			newTree: try syntheticTree([
				syntheticLeaf("n0", at: 0), syntheticLeaf("n1", at: 1),
			]),
			newEpoch: try makeEpochSecrets(seed: 0x77),
			newSecretKeys: [:],
			newInterimTranscriptHash: Data([0x99]),
			removesMember: true)

		let (outCore, outLocalClient) = try delta.apply(
			onto: core, localClient: localClient)

		#expect(outCore.context == oldContext)
		#expect(outCore.tree.leafCount == oldTree.leafCount)
		#expect(outCore.interimTranscriptHash == Data([0x0D]))
		#expect(outCore.epoch.initSecret == oldEpoch.initSecret)
		#expect(outCore.resumptionPsks == [2: oldPsk])
		#expect(Set(outCore.messageSecrets.keys) == [2])
		#expect(outCore.messageSecrets[2]?.senderDataSecret == oldStore.senderDataSecret)
		#expect(Set(outCore.exporterTrees.keys) == [2])

		#expect(outLocalClient.leafIndex == localClient.leafIndex)
		#expect(outLocalClient.secretKeys[0]?.data == localClient.secretKeys[0]?.data)
		#expect(outLocalClient.pendingUpdate != nil)
		#expect(outLocalClient.ownSend.epoch == 2)
		#expect(outLocalClient.ownSend.applicationChain?.headGeneration == 4)
	}

	/// The local client gets exactly its new secret keys.
	@Test
	func applyInstallsNewKeys() throws {
		let core = try makeCore()
		let localClient = try makeLocalClient(leaf: 0, keyTag: 0x01)
		let keys: [UInt32: MLS.HpkeSecretKey] = [
			0: try makeHpkeSecret(tag: 0xA1), 1: try makeHpkeSecret(tag: 0xA2),
		]
		let delta = try makeDelta(newSecretKeys: keys)

		let (_, out) = try delta.apply(onto: core, localClient: localClient)

		#expect(Set(out.secretKeys.keys) == [0, 1])
		#expect(out.secretKeys[0]?.data == keys[0]?.data)
		#expect(out.secretKeys[1]?.data == keys[1]?.data)
	}

	/// The advance clears the pending updates.
	@Test
	func applyRetiresPendingUpdates() throws {
		let core = try makeCore()
		let pending = (
			epoch: UInt64(2), node: UInt32(0),
			updates: [
				(
					publicKey: MLS.HpkePublicKey(Data([0x01])),
					secret: try makeHpkeSecret(tag: 0x21)
				)
			]
		)
		let localClient = try makeLocalClient(leaf: 0, pendingUpdate: pending)
		let delta = try makeDelta()

		let (_, out) = try delta.apply(onto: core, localClient: localClient)

		#expect(out.pendingUpdate == nil)
	}

	/// Own-send state resets to the new epoch, dropping a seeded ratchet chain.
	@Test
	func applyResetsOwnSendToNewEpoch() throws {
		let core = try makeCore(context: makeContext(epoch: 2))
		var seeded = MLS.LocalClient.OwnSendState(epoch: 2)
		seeded.handshakeChain = MLS.KeySchedule.RatchetChain(
			headGeneration: 3,
			headSecret: try SecretBytes(bytes: Data(repeating: 0x31, count: 32)))
		seeded.applicationChain = MLS.KeySchedule.RatchetChain(
			headGeneration: 7,
			headSecret: try SecretBytes(bytes: Data(repeating: 0x32, count: 32)))
		let localClient = try makeLocalClient(leaf: 0, ownSend: seeded)
		let delta = try makeDelta(
			base: makeContext(epoch: 2), newContext: makeContext(epoch: 3))

		let (_, out) = try delta.apply(onto: core, localClient: localClient)

		#expect(out.ownSend.epoch == 3)
		#expect(out.ownSend.handshakeChain == nil)
		#expect(out.ownSend.applicationChain == nil)
		#expect(out.ownSend.nextGeneration(isHandshake: true) == 0)
		#expect(out.ownSend.nextGeneration(isHandshake: false) == 0)
	}

	/// The advance installs the new context, tree, epoch secrets and transcript hash.
	@Test
	func applyInstallsNewContextTreeEpochAndTranscript() throws {
		let oldContext = makeContext(
			epoch: 2, treeHash: Data([0x10]), confirmedTranscriptHash: Data([0x11]))
		let core = try makeCore(
			context: oldContext,
			tree: try syntheticTree([syntheticLeaf("old", at: 0)]),
			interimTranscriptHash: Data([0x12]),
			epoch: try makeEpochSecrets(seed: 0x01))
		let localClient = try makeLocalClient(leaf: 0)

		let newContext = makeContext(
			epoch: 3, treeHash: Data([0x20]), confirmedTranscriptHash: Data([0x21]))
		let newTree = try syntheticTree([
			syntheticLeaf("new0", at: 0), syntheticLeaf("new1", at: 1),
		])
		let newEpoch = try makeEpochSecrets(seed: 0x40)
		let newTranscript = Data([0x22, 0x23])
		let delta = try makeDelta(
			base: oldContext, newContext: newContext, newTree: newTree,
			newEpoch: newEpoch, newInterimTranscriptHash: newTranscript)

		let (outCore, _) = try delta.apply(onto: core, localClient: localClient)

		#expect(outCore.context == newContext)
		#expect(outCore.tree.leafCount == newTree.leafCount)
		#expect(outCore.tree.nonBlankLeaves().count == 2)
		#expect(
			outCore.tree.leaf(at: MLS.LeafIndex(value: 0))?.encoded
				== newTree.leaf(at: MLS.LeafIndex(value: 0))?.encoded)
		#expect(
			outCore.tree.leaf(at: MLS.LeafIndex(value: 1))?.encoded
				== newTree.leaf(at: MLS.LeafIndex(value: 1))?.encoded)
		#expect(outCore.epoch.initSecret == newEpoch.initSecret)
		#expect(outCore.epoch.exporterSecret == newEpoch.exporterSecret)
		#expect(outCore.epoch.epochAuthenticator == newEpoch.epochAuthenticator)
		#expect(outCore.epoch.membershipKey == newEpoch.membershipKey)
		#expect(outCore.interimTranscriptHash == newTranscript)
	}

	/// Retained past-epoch stores come from the core, not the delta.
	@Test
	func applyKeepsRetainedStoresFromCore() throws {
		let provider = try #require(
			SwiftCryptoProvider().cipherSuiteProvider(for: .curve25519Aes128))
		var consumedStore = try makeMessageStore(epoch: 2, tag: 0x22)
		_ = try consumedStore.tree.consumeLeafSecret(for: MLS.LeafIndex(value: 0), provider)
		let chainKey = MLS.GroupEngine.MessageSecrets.ChainKey(
			leaf: MLS.LeafIndex(value: 1), isHandshake: false)
		consumedStore.chains[chainKey] = MLS.KeySchedule.RatchetChain(
			headGeneration: 5,
			headSecret: try SecretBytes(bytes: Data(repeating: 0x44, count: 32)))

		let core = try makeCore(
			context: makeContext(epoch: 2),
			retention: MLS.RetentionPolicy(messageSecretsDepth: 2),
			messageSecrets: [2: consumedStore])
		let localClient = try makeLocalClient(leaf: 0)

		let newStore = try makeMessageStore(epoch: 3, tag: 0x33)
		let delta = try makeDelta(
			base: makeContext(epoch: 2), newContext: makeContext(epoch: 3),
			newMessageStore: newStore)

		let (outCore, _) = try delta.apply(onto: core, localClient: localClient)

		#expect(Set(outCore.messageSecrets.keys) == [2, 3])
		let retained = try #require(outCore.messageSecrets[2])
		#expect(retained.senderDataSecret == consumedStore.senderDataSecret)
		#expect(retained.tree.nodeSecrets == consumedStore.tree.nodeSecrets)
		#expect(retained.chains[chainKey]?.headGeneration == 5)
		#expect(outCore.messageSecrets[3]?.senderDataSecret == newStore.senderDataSecret)
	}

	/// Message secrets are pruned against the new epoch.
	@Test
	func applyPrunesMessageSecretsAgainstNewEpoch() throws {
		var existing: [UInt64: MLS.GroupEngine.MessageSecrets] = [:]
		for epoch: UInt64 in 2...4 {
			existing[epoch] = try makeMessageStore(epoch: epoch, tag: UInt8(epoch + 10))
		}
		let core = try makeCore(
			context: makeContext(epoch: 4),
			retention: MLS.RetentionPolicy(messageSecretsDepth: 2),
			messageSecrets: existing)
		let localClient = try makeLocalClient(leaf: 0)

		// New epoch 5 with depth 2 retains {3, 4, 5} and drops epoch 2.
		let delta = try makeDelta(
			base: makeContext(epoch: 4), newContext: makeContext(epoch: 5),
			newMessageStore: try makeMessageStore(epoch: 5, tag: 0x55))
		let (outCore, _) = try delta.apply(onto: core, localClient: localClient)
		#expect(Set(outCore.messageSecrets.keys) == [3, 4, 5])

		// Depth 0 keeps only the new epoch.
		let depthZeroCore = try makeCore(
			context: makeContext(epoch: 4),
			retention: MLS.RetentionPolicy(messageSecretsDepth: 0),
			messageSecrets: existing)
		let deltaZero = try makeDelta(
			base: makeContext(epoch: 4), newContext: makeContext(epoch: 5))
		let (outZero, _) = try deltaZero.apply(
			onto: depthZeroCore, localClient: localClient)
		#expect(Set(outZero.messageSecrets.keys) == [5])

		// Below depth, pruning saturates at 0 and keeps every epoch.
		let shallowCore = try makeCore(
			context: makeContext(epoch: 1),
			retention: MLS.RetentionPolicy(messageSecretsDepth: 5),
			messageSecrets: [
				0: try makeMessageStore(epoch: 0, tag: 0x10),
				1: try makeMessageStore(epoch: 1, tag: 0x11),
			])
		let deltaShallow = try makeDelta(
			base: makeContext(epoch: 1), newContext: makeContext(epoch: 2))
		let (outShallow, _) = try deltaShallow.apply(
			onto: shallowCore, localClient: localClient)
		#expect(Set(outShallow.messageSecrets.keys) == [0, 1, 2])
	}

	/// The new resumption PSK is added and PSKs are pruned against the new epoch.
	@Test
	func applyAddsResumptionPskAndPrunesAgainstNewEpoch() throws {
		var psks: [UInt64: SecretBytes] = [:]
		for epoch: UInt64 in 2...4 {
			psks[epoch] = try SecretBytes(
				bytes: Data(repeating: UInt8(epoch + 20), count: 32))
		}
		let core = try makeCore(
			context: makeContext(epoch: 4),
			retention: MLS.RetentionPolicy(resumptionPskDepth: 2),
			resumptionPsks: psks)
		let localClient = try makeLocalClient(leaf: 0)

		let newPsk = try SecretBytes(bytes: Data(repeating: 0xEE, count: 32))
		let delta = try makeDelta(
			base: makeContext(epoch: 4), newContext: makeContext(epoch: 5),
			newResumptionPsk: newPsk)
		let (outCore, _) = try delta.apply(onto: core, localClient: localClient)

		// New epoch 5 with depth 2 retains {3, 4, 5} and drops epoch 2.
		#expect(Set(outCore.resumptionPsks.keys) == [3, 4, 5])
		#expect(outCore.resumptionPsks[3] == psks[3])
		#expect(outCore.resumptionPsks[4] == psks[4])
		#expect(outCore.resumptionPsks[5] == newPsk)

		// Depth 0 retains only the new epoch's PSK.
		let depthZeroCore = try makeCore(
			context: makeContext(epoch: 4),
			retention: MLS.RetentionPolicy(resumptionPskDepth: 0),
			resumptionPsks: psks)
		let deltaZero = try makeDelta(
			base: makeContext(epoch: 4), newContext: makeContext(epoch: 5),
			newResumptionPsk: newPsk)
		let (outZero, _) = try deltaZero.apply(
			onto: depthZeroCore, localClient: localClient)
		#expect(outZero.resumptionPsks == [5: newPsk])
	}

	/// Only the new epoch's exporter tree remains.
	@Test
	func applyReplacesExporterTree() throws {
		let oldExporter1 = try MLS.Extensions.ExporterTree(
			applicationExportSecret: Data(repeating: 0x11, count: 32))
		let oldExporter2 = try MLS.Extensions.ExporterTree(
			applicationExportSecret: Data(repeating: 0x22, count: 32))
		let core = try makeCore(
			context: makeContext(epoch: 2),
			exporterTrees: [1: oldExporter1, 2: oldExporter2])
		let localClient = try makeLocalClient(leaf: 0)

		let newExportSecret = try SecretBytes(bytes: Data(repeating: 0x77, count: 32))
		let newExporter = try MLS.Extensions.ExporterTree(
			applicationExportSecret: newExportSecret)
		let delta = try makeDelta(
			base: makeContext(epoch: 2), newContext: makeContext(epoch: 3),
			newExporterTree: newExporter)

		let (outCore, _) = try delta.apply(onto: core, localClient: localClient)

		#expect(Set(outCore.exporterTrees.keys) == [3])
		let provider = try #require(
			SwiftCryptoProvider().cipherSuiteProvider(for: .curve25519Aes128))
		let component = MLS.Extensions.ComponentID(rawValue: 42)
		var installed = try #require(outCore.exporterTrees[3])
		var expected = try MLS.Extensions.ExporterTree(
			applicationExportSecret: newExportSecret)
		#expect(
			try installed.safeExportSecret(provider, componentID: component)
				== expected.safeExportSecret(provider, componentID: component))
	}
}
