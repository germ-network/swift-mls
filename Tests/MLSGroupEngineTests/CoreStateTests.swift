import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSGroupEngine
import MLSSecretTree
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes
import Testing

/// Group-core state over a profile that is not RFC 9420.
@Suite struct CoreStateTests {
	private typealias Projection = SyntheticProjection

	private func makeContext(epoch: UInt64) -> MLS.GroupContext {
		MLS.GroupContext(
			version: .mls10, cipherSuite: .curve25519Aes128, groupID: syntheticGroupID,
			epoch: epoch, treeHash: Data([0xAA]), confirmedTranscriptHash: Data([0xBB]),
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
		epoch: UInt64,
		retention: MLS.RetentionPolicy = MLS.RetentionPolicy(),
		resumptionPsks: [UInt64: SecretBytes] = [:],
		messageSecrets: [UInt64: MLS.GroupEngine.MessageSecrets] = [:],
		exporterTrees: [UInt64: MLS.Extensions.ExporterTree] = [:]
	) throws -> MLS.GroupEngine.Core<Projection> {
		MLS.GroupEngine.Core<Projection>(
			context: makeContext(epoch: epoch),
			tree: try syntheticTree([syntheticLeaf("a", at: 0)]),
			interimTranscriptHash: Data([0xCC]),
			epoch: try makeEpochSecrets(),
			retention: retention,
			resumptionPsks: resumptionPsks,
			messageSecrets: messageSecrets,
			exporterTrees: exporterTrees)
	}

	private func makePlaceholderMessageSecrets(epoch: UInt64, tag: UInt8) throws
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

	/// Changing the retention policy prunes resumption PSKs at once.
	@Test
	func retentionChangePrunesResumptionPsks() throws {
		var psks: [UInt64: SecretBytes] = [:]
		for epoch: UInt64 in 0...5 {
			psks[epoch] = try SecretBytes(
				bytes: Data(repeating: UInt8(epoch + 1), count: 32))
		}
		var core = try makeCore(
			epoch: 5, retention: MLS.RetentionPolicy(resumptionPskDepth: 5),
			resumptionPsks: psks)

		core.retention = MLS.RetentionPolicy(resumptionPskDepth: 2)
		#expect(Set(core.resumptionPsks.keys) == [3, 4, 5])
		for epoch: UInt64 in 3...5 {
			#expect(core.resumptionPsks[epoch] == psks[epoch])
		}

		// Depth 0 keeps only the current epoch.
		core.retention = MLS.RetentionPolicy(resumptionPskDepth: 0)
		#expect(Set(core.resumptionPsks.keys) == [5])
		#expect(core.resumptionPsks[5] == psks[5])

		// Pruning anchors on context.epoch even when no entry sits at context.epoch.
		var sparse = try makeCore(
			epoch: 5, retention: MLS.RetentionPolicy(resumptionPskDepth: 5),
			resumptionPsks: [1: psks[1]!, 2: psks[2]!, 3: psks[3]!])
		sparse.retention.resumptionPskDepth = 2
		#expect(Set(sparse.resumptionPsks.keys) == [3])
		#expect(sparse.resumptionPsks[3] == psks[3])
	}

	/// Below the retention depth, pruning keeps every epoch.
	@Test
	func pruneSaturatesBelowDepth() throws {
		var psks: [UInt64: SecretBytes] = [:]
		for epoch: UInt64 in 0...3 {
			psks[epoch] = try SecretBytes(
				bytes: Data(repeating: UInt8(epoch + 10), count: 32))
		}
		var core = try makeCore(
			epoch: 2, retention: MLS.RetentionPolicy(resumptionPskDepth: 5),
			resumptionPsks: [0: psks[0]!, 1: psks[1]!, 2: psks[2]!])

		core.pruneResumptionPsks(currentEpoch: 2)
		#expect(Set(core.resumptionPsks.keys) == [0, 1, 2])
		for epoch: UInt64 in 0...2 {
			#expect(core.resumptionPsks[epoch] == psks[epoch])
		}

		// Boundary: currentEpoch == depth saturates at 0 and keeps epoch 0.
		var atDepth = try makeCore(
			epoch: 3, retention: MLS.RetentionPolicy(resumptionPskDepth: 3),
			resumptionPsks: psks)
		atDepth.pruneResumptionPsks(currentEpoch: 3)
		#expect(Set(atDepth.resumptionPsks.keys) == [0, 1, 2, 3])

		// Epoch 0 with depth 0 still retains epoch 0.
		var atZero = try makeCore(
			epoch: 0, retention: MLS.RetentionPolicy(resumptionPskDepth: 0),
			resumptionPsks: [0: psks[0]!])
		atZero.pruneResumptionPsks(currentEpoch: 0)
		#expect(Set(atZero.resumptionPsks.keys) == [0])
	}

	/// The epoch store holds a signature key for exactly the non-blank leaves.
	@Test
	func epochMessageStateKeysEveryNonBlankLeafBySignatureKey() throws {
		let leaf0 = syntheticLeaf("k0", sigKey: "s0", at: 0)
		let leaf2 = syntheticLeaf("k2", sigKey: "s2", at: 2)
		let leaf3 = syntheticLeaf("k3", sigKey: "s3", at: 3)
		let tree = try syntheticTree([leaf0, nil, leaf2, leaf3])
		let context = makeContext(epoch: 7)
		let senderDataSecret = try SecretBytes(bytes: Data(repeating: 0x11, count: 32))
		let encryptionSecret = try SecretBytes(bytes: Data(repeating: 0x22, count: 32))
		let exportSecret = try SecretBytes(bytes: Data(repeating: 0x33, count: 32))

		var (store, exporter) = try MLS.GroupEngine.Core<Projection>.makeEpochMessageState(
			context: context, senderDataSecret: senderDataSecret,
			encryptionSecret: encryptionSecret,
			applicationExportSecret: exportSecret, tree: tree)

		#expect(store.groupContext == context)
		#expect(store.senderDataSecret == senderDataSecret)
		#expect(store.chains.isEmpty)
		#expect(
			store.signatureKeys == [
				MLS.LeafIndex(value: 0): leaf0.view.signatureKey,
				MLS.LeafIndex(value: 2): leaf2.view.signatureKey,
				MLS.LeafIndex(value: 3): leaf3.view.signatureKey,
			])
		#expect(store.tree.leafCount == tree.leafCount)

		let provider = try #require(
			SwiftCryptoProvider().cipherSuiteProvider(for: .curve25519Aes128))
		var expectedTree = try MLS.SecretTree.ConsumingSecretTree(
			encryptionSecret: encryptionSecret, leafCount: tree.leafCount)
		#expect(
			try store.tree.consumeLeafSecret(for: MLS.LeafIndex(value: 2), provider)
				== expectedTree.consumeLeafSecret(
					for: MLS.LeafIndex(value: 2), provider))

		var expectedExporter = try MLS.Extensions.ExporterTree(
			applicationExportSecret: exportSecret)
		let component = MLS.Extensions.ComponentID(rawValue: 9)
		#expect(
			try exporter.safeExportSecret(provider, componentID: component)
				== expectedExporter.safeExportSecret(
					provider, componentID: component))
	}

	/// Installing prunes message secrets to the retention depth.
	@Test
	func installMessageSecretsPrunesToRetentionDepth() throws {
		var existing: [UInt64: MLS.GroupEngine.MessageSecrets] = [:]
		for epoch: UInt64 in 0...4 {
			existing[epoch] = try makePlaceholderMessageSecrets(
				epoch: epoch, tag: UInt8(epoch + 10))
		}
		var core = try makeCore(
			epoch: 1, retention: MLS.RetentionPolicy(messageSecretsDepth: 2),
			messageSecrets: existing)

		let newTree = try syntheticTree([syntheticLeaf("n0", at: 0)])
		let newSenderData = try SecretBytes(bytes: Data(repeating: 0x55, count: 32))
		try core.installMessageSecrets(
			context: makeContext(epoch: 5), senderDataSecret: newSenderData,
			encryptionSecret: Data(repeating: 0x66, count: 32),
			applicationExportSecret: Data(repeating: 0x77, count: 32), tree: newTree)

		// Prunes against the installed context's epoch (5), not core.context.epoch (1).
		#expect(Set(core.messageSecrets.keys) == [3, 4, 5])
		#expect(core.messageSecrets[3]?.senderDataSecret == existing[3]?.senderDataSecret)
		#expect(core.messageSecrets[4]?.senderDataSecret == existing[4]?.senderDataSecret)
		#expect(core.messageSecrets[5]?.senderDataSecret == newSenderData)
		#expect(core.messageSecrets[5]?.groupContext.epoch == 5)

		// Depth 0 keeps only the newly installed epoch.
		core.retention.messageSecretsDepth = 0
		try core.installMessageSecrets(
			context: makeContext(epoch: 6), senderDataSecret: newSenderData,
			encryptionSecret: Data(repeating: 0x66, count: 32),
			applicationExportSecret: Data(repeating: 0x77, count: 32), tree: newTree)
		#expect(Set(core.messageSecrets.keys) == [6])

		// Negative depth assigned after init clamps to 0 rather than trapping.
		core.retention.messageSecretsDepth = -1
		try core.installMessageSecrets(
			context: makeContext(epoch: 7), senderDataSecret: newSenderData,
			encryptionSecret: Data(repeating: 0x66, count: 32),
			applicationExportSecret: Data(repeating: 0x77, count: 32), tree: newTree)
		#expect(Set(core.messageSecrets.keys) == [7])

		// Below depth, pruning saturates at 0 and keeps every epoch.
		var shallow = try makeCore(
			epoch: 2, retention: MLS.RetentionPolicy(messageSecretsDepth: 5),
			messageSecrets: [0: existing[0]!, 1: existing[1]!])
		try shallow.installMessageSecrets(
			context: makeContext(epoch: 2), senderDataSecret: newSenderData,
			encryptionSecret: Data(repeating: 0x66, count: 32),
			applicationExportSecret: Data(repeating: 0x77, count: 32), tree: newTree)
		#expect(Set(shallow.messageSecrets.keys) == [0, 1, 2])
	}

	/// Installing keeps only the installed epoch's exporter tree.
	@Test
	func installMessageSecretsKeepsOnlyCurrentExporterTree() throws {
		let oldExporter2 = try MLS.Extensions.ExporterTree(
			applicationExportSecret: Data(repeating: 0x20, count: 32))
		let oldExporter3 = try MLS.Extensions.ExporterTree(
			applicationExportSecret: Data(repeating: 0x30, count: 32))
		var core = try makeCore(
			epoch: 3, exporterTrees: [2: oldExporter2, 3: oldExporter3])

		let newExportSecret = try SecretBytes(bytes: Data(repeating: 0x40, count: 32))
		try core.installMessageSecrets(
			context: makeContext(epoch: 4),
			senderDataSecret: Data(repeating: 0x11, count: 32),
			encryptionSecret: Data(repeating: 0x22, count: 32),
			applicationExportSecret: newExportSecret,
			tree: try syntheticTree([syntheticLeaf("a", at: 0)]))

		#expect(Set(core.exporterTrees.keys) == [4])
		let provider = try #require(
			SwiftCryptoProvider().cipherSuiteProvider(for: .curve25519Aes128))
		let component = MLS.Extensions.ComponentID(rawValue: 1)
		var installed = try #require(core.exporterTrees[4])
		var expected = try MLS.Extensions.ExporterTree(
			applicationExportSecret: newExportSecret)
		#expect(
			try installed.safeExportSecret(provider, componentID: component)
				== expected.safeExportSecret(provider, componentID: component))
	}

	/// Building the epoch store throws when a non-blank leaf does not decode.
	@Test
	func epochMessageStateThrowsWhenALeafDoesNotDecode() throws {
		var tree = try syntheticTree([syntheticLeaf("a", at: 0)])
		_ = try tree.insertLeaf(
			MLS.TreeKEM.LeafRecord(
				encryptionKey: TagSlot(Data("bad".utf8)), parentHash: nil,
				encoded: Data([0xFF])))

		#expect(throws: MLS.CodecError.self) {
			_ = try MLS.GroupEngine.Core<Projection>.makeEpochMessageState(
				context: makeContext(epoch: 1),
				senderDataSecret: Data(repeating: 0x11, count: 32),
				encryptionSecret: Data(repeating: 0x22, count: 32),
				applicationExportSecret: Data(repeating: 0x33, count: 32),
				tree: tree)
		}
	}
}
