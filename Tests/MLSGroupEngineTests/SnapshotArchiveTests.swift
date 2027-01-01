import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSGroupEngine
import MLSKeySchedule
import MLSSecretTree
import MLSTreeMath
import MLSVocabulary
import SecretBytes
import Testing

/// The tree-independent snapshot sections (spec/snapshot.md §4.2-§4.6), made
/// and restored by the engine with no profile in scope. Each direction is
/// checked against literal values, so a slip made symmetrically on both sides
/// still fails.
@Suite struct SnapshotArchiveTests {
	private typealias Engine = MLS.GroupEngine

	private func secret(_ byte: UInt8, count: Int = 32) throws -> SecretBytes {
		try SecretBytes(bytes: Data(repeating: byte, count: count))
	}

	private func field(_ byte: UInt8, count: Int = 32) throws -> SecretField<SecretBytes> {
		SecretField(wrappedValue: try secret(byte, count: count))
	}

	private func context(epoch: UInt64, groupID: Data = Data([0x47])) -> MLS.GroupContext {
		MLS.GroupContext(
			version: .mls10, cipherSuite: .curve25519Aes128, groupID: groupID,
			epoch: epoch, treeHash: Data([0xAA]), confirmedTranscriptHash: Data([0xBB]),
			extensions: [])
	}

	private func wrongLength(
		field: String, expected: Int, actual: Int, _ body: () throws -> Void
	) {
		#expect(
			throws: MLS.SnapshotError.wrongLength(
				field: field, expected: expected, actual: actual), performing: body)
	}

	@Test(
		"live, skipped-key and retired ratchet chains archive to the literal §4.3 Chain values"
	)
	func chainArchivesToLiteral() throws {
		let live = MLS.KeySchedule.RatchetChain(
			headGeneration: 5, headSecret: try secret(0x11),
			skipped: [2: (key: try secret(0x22, count: 16), nonce: Data([0x33, 0x34]))])
		#expect(
			Engine.ChainArchive(live)
				== Engine.ChainArchive(
					headGeneration: 5, headSecret: try field(0x11),
					skipped: Engine.IntegerKeyedMap([
						2: Engine.SkippedKeyArchive(
							key: try secret(0x22, count: 16),
							nonce: Data([0x33, 0x34]))
					])))

		// A retired chain's in-memory generation has wrapped to 0; the archive says 2^32.
		let retired = MLS.KeySchedule.RatchetChain(
			headGeneration: 0, headSecret: nil,
			skipped: [7: (key: try secret(0x44, count: 16), nonce: Data([0x55]))])
		#expect(
			Engine.ChainArchive(retired)
				== Engine.ChainArchive(
					headGeneration: 1 << 32, headSecret: nil,
					skipped: Engine.IntegerKeyedMap([
						7: Engine.SkippedKeyArchive(
							key: try secret(0x44, count: 16),
							nonce: Data([0x55]))
					])))

		#expect(
			Engine.ChainArchive(.init(headGeneration: 9, headSecret: try secret(0x66)))
				== Engine.ChainArchive(
					headGeneration: 9, headSecret: try field(0x66),
					skipped: Engine.IntegerKeyedMap([:])))
	}

	@Test(
		"literal §4.3 Chain values restore to the live, skipped-key and retired ratchet chains"
	)
	func chainRestoresFromLiteral() throws {
		let live = try Engine.ChainArchive(
			headGeneration: 5, headSecret: try field(0x11),
			skipped: Engine.IntegerKeyedMap([
				2: Engine.SkippedKeyArchive(
					key: try secret(0x22, count: 16), nonce: Data([0x33, 0x34]))
			])
		).restoredChain(hashSize: 32, aeadKeySize: 16, aeadNonceSize: 2)
		#expect(live.headGeneration == 5)
		#expect(live.headSecret == (try secret(0x11)))
		#expect(live.skipped.count == 1)
		#expect(live.skipped[2]?.key == (try secret(0x22, count: 16)))
		#expect(live.skipped[2]?.nonce == Data([0x33, 0x34]))

		// Retired chains may carry skipped keys below the 2^32 ceiling.
		let retired = try Engine.ChainArchive(
			headGeneration: 1 << 32, headSecret: nil,
			skipped: Engine.IntegerKeyedMap([
				7: Engine.SkippedKeyArchive(
					key: try secret(0x44, count: 16), nonce: Data([0x55]))
			])
		).restoredChain(hashSize: 32, aeadKeySize: 16, aeadNonceSize: 1)
		#expect(retired.headGeneration == 0)
		#expect(retired.headSecret == nil)
		#expect(retired.skipped[7]?.nonce == Data([0x55]))

		let empty = Engine.IntegerKeyedMap<Engine.SkippedKeyArchive>([:])
		#expect(
			throws: MLS.SnapshotError.malformedChainRetirement(
				headGeneration: 1 << 32, headSecretPresent: true)
		) {
			try Engine.ChainArchive(
				headGeneration: 1 << 32, headSecret: try field(0x11), skipped: empty
			)
			.restoredChain(hashSize: 32, aeadKeySize: 16, aeadNonceSize: 12)
		}
		#expect(
			throws: MLS.SnapshotError.malformedChainRetirement(
				headGeneration: 4, headSecretPresent: false)
		) {
			try Engine.ChainArchive(headGeneration: 4, headSecret: nil, skipped: empty)
				.restoredChain(hashSize: 32, aeadKeySize: 16, aeadNonceSize: 12)
		}
		let atHead = Engine.IntegerKeyedMap([
			3: Engine.SkippedKeyArchive(
				key: try secret(0x22, count: 16), nonce: Data([0x01]))
		])
		#expect(
			throws: MLS.SnapshotError.skippedGenerationNotBelowHead(
				generation: 3, headGeneration: 3)
		) {
			try Engine.ChainArchive(
				headGeneration: 3, headSecret: try field(0x11), skipped: atHead
			)
			.restoredChain(hashSize: 32, aeadKeySize: 16, aeadNonceSize: 1)
		}
		wrongLength(field: "head_secret", expected: 48, actual: 32) {
			_ = try Engine.ChainArchive(
				headGeneration: 1, headSecret: try field(0x11), skipped: empty
			)
			.restoredChain(hashSize: 48, aeadKeySize: 16, aeadNonceSize: 12)
		}
		wrongLength(field: "skipped.key", expected: 32, actual: 16) {
			_ = try Engine.ChainArchive(
				headGeneration: 4, headSecret: try field(0x11), skipped: atHead
			)
			.restoredChain(hashSize: 32, aeadKeySize: 32, aeadNonceSize: 1)
		}
		wrongLength(field: "skipped.nonce", expected: 12, actual: 1) {
			_ = try Engine.ChainArchive(
				headGeneration: 4, headSecret: try field(0x11), skipped: atHead
			)
			.restoredChain(hashSize: 32, aeadKeySize: 16, aeadNonceSize: 12)
		}
	}

	private func store(leafCount: UInt32 = 2, chainLeaf: UInt32 = 1) throws
		-> Engine.MessageSecretStoreArchive
	{
		let chain = Engine.ChainArchive(
			headGeneration: 3, headSecret: try field(0x11),
			skipped: Engine.IntegerKeyedMap([:]))
		return Engine.MessageSecretStoreArchive(
			groupContext: try context(epoch: 4).mlsEncoded(),
			senderDataSecret: try secret(0x71),
			signatureKeys: Engine.IntegerKeyedMap([0: Data([0xA0]), 1: Data([0xA1])]),
			secretTree: Engine.SecretTreeStateArchive(
				leafCount: leafCount,
				nodeSecrets: Engine.IntegerKeyedMap([
					0: try field(0x81), 2: try field(0x82),
				])),
			chains: Engine.IntegerKeyedMap([UInt64(chainLeaf) << 1 | 1: chain]))
	}

	@Test(
		"a message-secret store archives to its literal §4.3 store, packing chain keys as leaf << 1 | kind"
	)
	func storeArchivesToLiteral() throws {
		let live = Engine.MessageSecrets(
			groupContext: context(epoch: 4), senderDataSecret: try secret(0x71),
			signatureKeys: [
				MLS.LeafIndex(value: 0): MLS.SignaturePublicKey(Data([0xA0])),
				MLS.LeafIndex(value: 1): MLS.SignaturePublicKey(Data([0xA1])),
			],
			tree: MLS.SecretTree.ConsumingSecretTree(
				restoringNodeSecrets: [0: try secret(0x81), 2: try secret(0x82)],
				leafCount: try MLS.LeafCount(validating: 2)),
			chains: [
				Engine.MessageSecrets.ChainKey(
					leaf: MLS.LeafIndex(value: 1), isHandshake: true):
					MLS.KeySchedule.RatchetChain(
						headGeneration: 3, headSecret: try secret(0x11)),
				Engine.MessageSecrets.ChainKey(
					leaf: MLS.LeafIndex(value: 1), isHandshake: false):
					MLS.KeySchedule.RatchetChain(
						headGeneration: 4, headSecret: try secret(0x12)),
			])
		let archived = try Engine.MessageSecretStoreArchive(live)
		let empty = Engine.IntegerKeyedMap<Engine.SkippedKeyArchive>([:])
		var expected = try store()
		expected.chains = Engine.IntegerKeyedMap([
			2: Engine.ChainArchive(
				headGeneration: 3, headSecret: try field(0x11), skipped: empty),
			3: Engine.ChainArchive(
				headGeneration: 4, headSecret: try field(0x12), skipped: empty),
		])
		#expect(archived == expected)
	}

	@Test("an inconsistent or out-of-range store is rejected")
	func storeRejectsOutOfRangeChainLeaf() throws {
		let ctx = context(epoch: 4)
		let bytes = try ctx.mlsEncoded()
		func restore(_ archive: Engine.MessageSecretStoreArchive) throws
			-> Engine.MessageSecrets
		{
			try archive.restoredStore(
				epoch: 4, topLevel: ctx, topLevelContextBytes: bytes, hashSize: 32,
				aeadKeySize: 16, aeadNonceSize: 12)
		}
		let restored = try restore(try store())
		#expect(restored.chains.count == 1)
		#expect(
			restored.chains[
				Engine.MessageSecrets.ChainKey(
					leaf: MLS.LeafIndex(value: 1), isHandshake: false)]?
				.headGeneration == 3)
		#expect(
			restored.signatureKeys[MLS.LeafIndex(value: 1)]
				== MLS.SignaturePublicKey(Data([0xA1])))
		#expect(restored.tree.nodeSecrets.count == 2)

		#expect(
			throws: MLS.SnapshotError.inconsistentStore("chains leaf 2 >= leaf_count 2")
		) {
			_ = try restore(try store(chainLeaf: 2))
		}
		#expect(
			throws: MLS.SnapshotError.inconsistentStore(
				"current-epoch store group_context not byte-identical to core")
		) {
			_ = try store().restoredStore(
				epoch: 4, topLevel: ctx, topLevelContextBytes: bytes + [0x00],
				hashSize: 32,
				aeadKeySize: 16, aeadNonceSize: 12)
		}
		var otherGroup = try store()
		otherGroup.groupContext = try context(epoch: 4, groupID: Data([0x48])).mlsEncoded()
		#expect(
			throws: MLS.SnapshotError.inconsistentStore(
				"store 4 group_context suite/group_id mismatch")
		) {
			_ = try restore(otherGroup)
		}
		var noSignatureKeys = try store()
		noSignatureKeys.signatureKeys = Engine.IntegerKeyedMap([:])
		#expect(throws: MLS.SnapshotError.unexpectedlyEmpty(field: "signature_keys")) {
			_ = try restore(noSignatureKeys)
		}
		var farSignatureKey = try store()
		farSignatureKey.signatureKeys.entries[2] = Data([0xA2])
		#expect(
			throws: MLS.SnapshotError.inconsistentStore(
				"signature_keys leaf 2 >= leaf_count 2")
		) {
			_ = try restore(farSignatureKey)
		}
		var farNode = try store()
		farNode.secretTree.nodeSecrets.entries[3] = try field(0x83)
		#expect(
			throws: MLS.SnapshotError.inconsistentStore(
				"node_secrets index 3 out of range for leaf_count 2")
		) {
			_ = try restore(farNode)
		}
		wrongLength(field: "sender_data_secret", expected: 48, actual: 32) {
			_ = try store().restoredStore(
				epoch: 4, topLevel: ctx, topLevelContextBytes: bytes, hashSize: 48,
				aeadKeySize: 16, aeadNonceSize: 12)
		}
		#expect(
			throws: MLS.SnapshotError.inconsistentStore(
				"store map key 3 != group_context.epoch 4")
		) {
			_ = try store().restoredStore(
				epoch: 3, topLevel: ctx, topLevelContextBytes: bytes, hashSize: 32,
				aeadKeySize: 16, aeadNonceSize: 12)
		}
	}

	@Test(
		"epoch secrets and retention archive to their literal §4.2 and §4.4 values, field by field"
	)
	func epochSecretsAndRetentionArchiveToLiteral() throws {
		let secrets = MLS.EpochSecrets(
			restoringInitSecret: try secret(0x01), exporterSecret: try secret(0x02),
			epochAuthenticator: Data(repeating: 0x03, count: 32),
			membershipKey: try secret(0x04))
		let archive = Engine.EpochSecretsArchive(secrets)
		#expect(archive.initSecret == (try secret(0x01)))
		#expect(archive.exporterSecret == (try secret(0x02)))
		#expect(archive.epochAuthenticator == Data(repeating: 0x03, count: 32))
		#expect(archive.membershipKey == (try secret(0x04)))

		let restored = try archive.restoredSecrets(hashSize: 32)
		#expect(restored.initSecret == (try secret(0x01)))
		#expect(restored.exporterSecret == (try secret(0x02)))
		#expect(restored.epochAuthenticator == Data(repeating: 0x03, count: 32))
		#expect(restored.membershipKey == (try secret(0x04)))
		wrongLength(field: "init_secret", expected: 48, actual: 32) {
			_ = try archive.restoredSecrets(hashSize: 48)
		}
		var shortExporter = archive
		shortExporter.exporterSecret = try secret(0x02, count: 31)
		wrongLength(field: "exporter_secret", expected: 32, actual: 31) {
			_ = try shortExporter.restoredSecrets(hashSize: 32)
		}
		var shortLocalClient = archive
		shortLocalClient.membershipKey = try secret(0x04, count: 31)
		wrongLength(field: "membership_key", expected: 32, actual: 31) {
			_ = try shortLocalClient.restoredSecrets(hashSize: 32)
		}
		var shortAuthenticator = archive
		shortAuthenticator.epochAuthenticator = Data(repeating: 0x03, count: 31)
		wrongLength(field: "epoch_authenticator", expected: 32, actual: 31) {
			_ = try shortAuthenticator.restoredSecrets(hashSize: 32)
		}

		let retention = try Engine.RetentionArchive(
			narrowing: MLS.RetentionPolicy(
				resumptionPskDepth: 2, messageSecretsDepth: 3, maxForwardJump: 1000,
				maxSkippedKeysPerSender: 900))
		#expect(
			retention
				== Engine.RetentionArchive(
					resumptionPskDepth: 2, messageSecretsDepth: 3,
					maxForwardJump: 1000,
					maxSkippedKeysPerSender: 900))
		#expect(retention.policy.resumptionPskDepth == 2)
		#expect(retention.policy.messageSecretsDepth == 3)
		#expect(retention.policy.maxForwardJump == 1000)
		#expect(retention.policy.maxSkippedKeysPerSender == 900)
		let tooBig = 1 << 32
		let outOfRange: [(String, MLS.RetentionPolicy)] = [
			("resumption_psk_depth", MLS.RetentionPolicy(resumptionPskDepth: tooBig)),
			("message_secrets_depth", MLS.RetentionPolicy(messageSecretsDepth: tooBig)),
			("max_forward_jump", MLS.RetentionPolicy(maxForwardJump: tooBig)),
			(
				"max_skipped_keys_per_sender",
				MLS.RetentionPolicy(maxSkippedKeysPerSender: tooBig)
			),
		]
		for (name, policy) in outOfRange {
			#expect(
				throws: MLS.SnapshotError.retentionValueOutOfRange(
					field: name, value: UInt64(tooBig))
			) {
				_ = try Engine.RetentionArchive(narrowing: policy)
			}
		}
	}

	@Test(
		"seeded own send state archives to its literal chains, and unseeded or stale state to none"
	)
	func ownSendArchivesToLiteral() throws {
		var state = MLS.LocalClient.OwnSendState(epoch: 6)
		#expect(Engine.OwnSendArchive(seeded: state, currentEpoch: 6) == nil)

		state.handshakeChain = MLS.KeySchedule.RatchetChain(
			headGeneration: 2, headSecret: try secret(0x91))
		state.applicationChain = MLS.KeySchedule.RatchetChain(
			headGeneration: 4, headSecret: try secret(0x92))
		let archived = try #require(Engine.OwnSendArchive(seeded: state, currentEpoch: 6))
		let empty = Engine.IntegerKeyedMap<Engine.SkippedKeyArchive>([:])
		#expect(
			archived
				== Engine.OwnSendArchive(
					handshakeChain: Engine.ChainArchive(
						headGeneration: 2, headSecret: try field(0x91),
						skipped: empty),
					applicationChain: Engine.ChainArchive(
						headGeneration: 4, headSecret: try field(0x92),
						skipped: empty)))
		#expect(Engine.OwnSendArchive(seeded: state, currentEpoch: 7) == nil)

		let restored = try Engine.OwnSendArchive.restoredState(
			from: archived, currentEpoch: 6, hashSize: 32, aeadKeySize: 16,
			aeadNonceSize: 12)
		#expect(restored.epoch == 6)
		#expect(restored.nextGeneration(isHandshake: true) == 2)
		#expect(restored.nextGeneration(isHandshake: false) == 4)
		#expect(restored.applicationChain?.headSecret == (try secret(0x92)))

		let fresh = try Engine.OwnSendArchive.restoredState(
			from: nil, currentEpoch: 9, hashSize: 32, aeadKeySize: 16, aeadNonceSize: 12
		)
		#expect(fresh.epoch == 9)
		#expect(fresh.handshakeChain == nil)
		#expect(fresh.applicationChain == nil)
	}

	@Test(
		"a pending update set archives to dense index-keyed entries, and restores with epoch and node 2 * leaf"
	)
	func pendingUpdateArchivesDensely() throws {
		typealias Entry = Engine.PendingUpdateEntryArchive
		#expect(Entry.entries(for: nil) == nil)
		#expect(Entry.entries(for: (epoch: 1, node: 6, updates: [])) == nil)

		let pending = (
			epoch: UInt64(1), node: UInt32(6),
			updates: [
				(
					publicKey: MLS.HpkePublicKey(Data([0x01])),
					secret: try MLS.HpkeSecretKey(Data([0xB0, 0xB1]))
				),
				(
					publicKey: MLS.HpkePublicKey(Data([0x02])),
					secret: try MLS.HpkeSecretKey(Data([0xC0, 0xC1]))
				),
			]
		)
		let entries = try #require(Entry.entries(for: pending))
		#expect(
			entries
				== Engine.IntegerKeyedMap([
					0: Entry(
						publicKey: Data([0x01]),
						secret: try SecretBytes(bytes: Data([0xB0, 0xB1]))),
					1: Entry(
						publicKey: Data([0x02]),
						secret: try SecretBytes(bytes: Data([0xC0, 0xC1]))),
				]))

		let restored = try Entry.restoredUpdate(
			from: entries, leafIndex: MLS.LeafIndex(value: 3), currentEpoch: 8,
			secretKeySize: 2)
		#expect(restored.epoch == 8)
		#expect(restored.node == 6)
		#expect(restored.updates.map(\.publicKey.data) == [Data([0x01]), Data([0x02])])
		#expect(
			restored.updates.map(\.secret.data) == [
				try SecretBytes(bytes: Data([0xB0, 0xB1])),
				try SecretBytes(bytes: Data([0xC0, 0xC1])),
			])

		#expect(throws: MLS.SnapshotError.unexpectedlyEmpty(field: "pending_update")) {
			_ = try Entry.restoredUpdate(
				from: Engine.IntegerKeyedMap([:]),
				leafIndex: MLS.LeafIndex(value: 0),
				currentEpoch: 0, secretKeySize: nil)
		}
		var sparse = entries
		sparse.entries[2] = sparse.entries.removeValue(forKey: 1)
		#expect(
			throws: MLS.SnapshotError.inconsistentStore(
				"pending_update keys are not dense 0..<count (index 2)")
		) {
			_ = try Entry.restoredUpdate(
				from: sparse, leafIndex: MLS.LeafIndex(value: 0), currentEpoch: 0,
				secretKeySize: nil)
		}
		wrongLength(field: "pending_update.secret", expected: 32, actual: 2) {
			_ = try Entry.restoredUpdate(
				from: entries, leafIndex: MLS.LeafIndex(value: 0), currentEpoch: 0,
				secretKeySize: 32)
		}
	}

	@Test(
		"the exporter tree archives as its literal frontier and restores with the §4.6 checks"
	)
	func exporterTreeArchivesAndRestores() throws {
		let tree = MLS.Extensions.ExporterTree(
			restoringFrontier: [5: try secret(0xE1), 70000: try secret(0xE2)])
		let archive = Engine.SecretTreeStateArchive(exporterTree: tree)
		#expect(
			archive
				== Engine.SecretTreeStateArchive(
					leafCount: 1 << 16,
					nodeSecrets: Engine.IntegerKeyedMap([
						5: try field(0xE1), 70000: try field(0xE2),
					])))
		let restored = try archive.restoredExporterTree(hashSize: 32)
		#expect(restored.frontier == [5: try secret(0xE1), 70000: try secret(0xE2)])

		var wrongCount = archive
		wrongCount.leafCount = 1 << 15
		#expect(
			throws: MLS.SnapshotError.inconsistentStore(
				"exporter_tree leaf_count 32768 is not 2^16")
		) {
			_ = try wrongCount.restoredExporterTree(hashSize: 32)
		}
		var outOfBounds = archive
		outOfBounds.nodeSecrets.entries[131071] = try field(0xE3)
		#expect(
			throws: MLS.SnapshotError.inconsistentStore(
				"exporter_tree node index 131071 outside a 2^16-leaf tree")
		) {
			_ = try outOfBounds.restoredExporterTree(hashSize: 32)
		}
		wrongLength(field: "exporter_tree node_secret", expected: 48, actual: 32) {
			_ = try archive.restoredExporterTree(hashSize: 48)
		}
	}

	@Test(
		"windowed maps keep exactly the epochs the retention policy retains, and restore rejects any outside it"
	)
	func windowedMapsHonourRetention() throws {
		let policy = MLS.RetentionPolicy(resumptionPskDepth: 1, messageSecretsDepth: 2)
		let retention = try Engine.RetentionArchive(narrowing: policy)
		let psks = Dictionary(
			uniqueKeysWithValues: try (0...5).map {
				($0 as UInt64, try secret(UInt8($0)))
			})

		// At epoch 5 depth 1 keeps {4, 5}; depth 2 keeps {3, 4, 5}.
		let pskMap = Engine.resumptionPskArchive(psks, epoch: 5, policy: policy)
		#expect(Set(pskMap.entries.keys) == [4, 5])
		#expect(pskMap.entries[4] == (try field(4)))

		let ctx = context(epoch: 5)
		let bytes = try ctx.mlsEncoded()
		let stores = Dictionary(
			uniqueKeysWithValues: try (0...5).map {
				epoch -> (UInt64, Engine.MessageSecrets) in
				(
					UInt64(epoch),
					Engine.MessageSecrets(
						groupContext: context(epoch: UInt64(epoch)),
						senderDataSecret: try secret(0x71),
						signatureKeys: [
							MLS.LeafIndex(value: 0):
								MLS.SignaturePublicKey(Data([0xA0]))
						],
						tree: MLS.SecretTree.ConsumingSecretTree(
							restoringNodeSecrets: [0: try secret(0x81)],
							leafCount: try MLS.LeafCount(validating: 1))
					)
				)
			})
		let storeMap = try Engine.messageSecretsArchive(stores, epoch: 5, policy: policy)
		#expect(Set(storeMap.entries.keys) == [3, 4, 5])

		let restoredPsks = try Engine.restoredResumptionPsks(
			from: pskMap, epoch: 5, retention: retention, hashSize: 32)
		#expect(Set(restoredPsks.keys) == [4, 5])
		let restoredStores = try Engine.restoredMessageSecrets(
			from: storeMap, context: ctx, contextBytes: bytes, retention: retention,
			hashSize: 32, aeadKeySize: 16, aeadNonceSize: 12)
		#expect(Set(restoredStores.keys) == [3, 4, 5])

		// Restore rejects an epoch below the floor, above the current epoch, a
		// missing current epoch, and an empty map.
		var tooOld = pskMap
		tooOld.entries[3] = try field(3)
		#expect(
			throws: MLS.SnapshotError.inconsistentStore(
				"resumption_psk epoch 3 outside window [4, 5]")
		) {
			_ = try Engine.restoredResumptionPsks(
				from: tooOld, epoch: 5, retention: retention, hashSize: 32)
		}
		var tooNew = pskMap
		tooNew.entries[6] = try field(6)
		#expect(
			throws: MLS.SnapshotError.inconsistentStore(
				"resumption_psk epoch 6 outside window [4, 5]")
		) {
			_ = try Engine.restoredResumptionPsks(
				from: tooNew, epoch: 5, retention: retention, hashSize: 32)
		}
		var noCurrent = pskMap
		noCurrent.entries[5] = nil
		#expect(
			throws: MLS.SnapshotError.inconsistentStore(
				"resumption_psks missing current epoch 5")
		) {
			_ = try Engine.restoredResumptionPsks(
				from: noCurrent, epoch: 5, retention: retention, hashSize: 32)
		}
		#expect(throws: MLS.SnapshotError.unexpectedlyEmpty(field: "resumption_psks")) {
			_ = try Engine.restoredResumptionPsks(
				from: Engine.IntegerKeyedMap([:]), epoch: 5, retention: retention,
				hashSize: 32)
		}
		wrongLength(field: "resumption_psk", expected: 48, actual: 32) {
			_ = try Engine.restoredResumptionPsks(
				from: pskMap, epoch: 5, retention: retention, hashSize: 48)
		}

		var storeTooOld = storeMap
		storeTooOld.entries[2] = storeMap.entries[3]
		#expect(
			throws: MLS.SnapshotError.inconsistentStore(
				"message_secrets epoch 2 outside window [3, 5]")
		) {
			_ = try Engine.restoredMessageSecrets(
				from: storeTooOld, context: ctx, contextBytes: bytes,
				retention: retention,
				hashSize: 32, aeadKeySize: 16, aeadNonceSize: 12)
		}
		var storeTooNew = storeMap
		storeTooNew.entries[6] = storeMap.entries[5]
		#expect(
			throws: MLS.SnapshotError.inconsistentStore(
				"message_secrets epoch 6 outside window [3, 5]")
		) {
			_ = try Engine.restoredMessageSecrets(
				from: storeTooNew, context: ctx, contextBytes: bytes,
				retention: retention,
				hashSize: 32, aeadKeySize: 16, aeadNonceSize: 12)
		}
		var storeNoCurrent = storeMap
		storeNoCurrent.entries[5] = nil
		#expect(
			throws: MLS.SnapshotError.inconsistentStore(
				"message_secrets missing current epoch 5")
		) {
			_ = try Engine.restoredMessageSecrets(
				from: storeNoCurrent, context: ctx, contextBytes: bytes,
				retention: retention,
				hashSize: 32, aeadKeySize: 16, aeadNonceSize: 12)
		}
		#expect(throws: MLS.SnapshotError.unexpectedlyEmpty(field: "message_secrets")) {
			_ = try Engine.restoredMessageSecrets(
				from: Engine.IntegerKeyedMap([:]), context: ctx,
				contextBytes: bytes, retention: retention,
				hashSize: 32, aeadKeySize: 16, aeadNonceSize: 12)
		}

		// A window deeper than the epoch saturates the floor at 0.
		let deep = MLS.RetentionPolicy(resumptionPskDepth: 10)
		#expect(
			Set(Engine.resumptionPskArchive(psks, epoch: 5, policy: deep).entries.keys)
				== [0, 1, 2, 3, 4, 5])
	}
}
