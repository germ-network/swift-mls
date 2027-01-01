import Foundation
import MLSCodec
import MLSKeySchedule
import MLSSecretTree
import MLSTreeMath
import MLSVocabulary
import SecretBytes

extension MLS.GroupEngine {
	/// spec/snapshot.md §4.3: one epoch's message-secret store. Holds the group
	/// context, sender-data secret, signature keys, secret tree, and remote
	/// senders' ratchets with their skipped keys. The client's own send ratchets
	/// are in `LocalClientArchive.ownSend`.
	package struct MessageSecretStoreArchive: Codable, Sendable, Equatable {
		package var groupContext: Data
		@SecretField package var senderDataSecret: SecretBytes
		package var signatureKeys: IntegerKeyedMap<Data>
		package var secretTree: SecretTreeStateArchive
		package var chains: IntegerKeyedMap<ChainArchive>

		package init(
			groupContext: Data, senderDataSecret: SecretBytes,
			signatureKeys: IntegerKeyedMap<Data>, secretTree: SecretTreeStateArchive,
			chains: IntegerKeyedMap<ChainArchive>
		) {
			self.groupContext = groupContext
			self.senderDataSecret = senderDataSecret
			self.signatureKeys = signatureKeys
			self.secretTree = secretTree
			self.chains = chains
		}

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case groupContext = 0
			case senderDataSecret = 1
			case signatureKeys = 2
			case secretTree = 3
			case chains = 4
		}
	}
}

extension MLS.GroupEngine.MessageSecretStoreArchive {
	package init(_ store: MLS.GroupEngine.MessageSecrets) throws {
		let signatureKeys = MLS.GroupEngine.IntegerKeyedMap(
			Dictionary(
				uniqueKeysWithValues: store.signatureKeys.map {
					(UInt64($0.key.value), $0.value.data)
				}))
		let nodeSecrets = MLS.GroupEngine.IntegerKeyedMap(
			Dictionary(
				uniqueKeysWithValues: store.tree.nodeSecrets.map {
					(UInt64($0.key), SecretField(wrappedValue: $0.value))
				}))
		let chains = MLS.GroupEngine.IntegerKeyedMap(
			Dictionary(
				uniqueKeysWithValues: store.chains.map {
					(
						Self.packChainKey($0.key),
						MLS.GroupEngine.ChainArchive($0.value)
					)
				}))
		self.init(
			groupContext: try store.groupContext.mlsEncoded(),
			senderDataSecret: store.senderDataSecret,
			signatureKeys: signatureKeys,
			secretTree: MLS.GroupEngine.SecretTreeStateArchive(
				leafCount: store.tree.leafCount.value, nodeSecrets: nodeSecrets),
			chains: chains)
	}

	/// spec/snapshot.md §4.3: `key = (leaf << 1) | kind`, kind bit 0 =
	/// handshake, 1 = application.
	private static func packChainKey(_ key: MLS.GroupEngine.MessageSecrets.ChainKey) -> UInt64 {
		(UInt64(key.leaf.value) << 1) | (key.isHandshake ? 0 : 1)
	}

	package func restoredStore(
		epoch: UInt64, topLevel: MLS.GroupContext, topLevelContextBytes: Data,
		hashSize: Int, aeadKeySize: Int, aeadNonceSize: Int
	) throws -> MLS.GroupEngine.MessageSecrets {
		let storeContext = try MLS.GroupContext(mlsEncoded: groupContext)
		// spec/snapshot.md §4.3: same suite + group_id as core.group_context
		// (§4.1.1), epoch equals the map key, current-epoch store byte-identical.
		guard storeContext.cipherSuite == topLevel.cipherSuite,
			storeContext.groupID == topLevel.groupID
		else {
			throw MLS.SnapshotError.inconsistentStore(
				"store \(epoch) group_context suite/group_id mismatch")
		}
		guard storeContext.epoch == epoch else {
			throw MLS.SnapshotError.inconsistentStore(
				"store map key \(epoch) != group_context.epoch \(storeContext.epoch)"
			)
		}
		if epoch == topLevel.epoch, groupContext != topLevelContextBytes {
			throw MLS.SnapshotError.inconsistentStore(
				"current-epoch store group_context not byte-identical to core")
		}

		try MLS.GroupEngine.requireLength(
			senderDataSecret.byteCount, expected: hashSize, field: "sender_data_secret")
		let leafCount = try MLS.LeafCount(validating: secretTree.leafCount)

		// spec/snapshot.md §4.3: signature_keys leaf < leaf_count, never empty.
		guard !signatureKeys.entries.isEmpty else {
			throw MLS.SnapshotError.unexpectedlyEmpty(field: "signature_keys")
		}
		var restoredSignatureKeys: [MLS.LeafIndex: MLS.SignaturePublicKey] = [:]
		for (leafKey, keyBytes) in signatureKeys.entries {
			guard leafKey < UInt64(leafCount.value) else {
				throw MLS.SnapshotError.inconsistentStore(
					"signature_keys leaf \(leafKey) >= leaf_count \(leafCount.value)"
				)
			}
			restoredSignatureKeys[MLS.LeafIndex(value: UInt32(leafKey))] =
				MLS.SignaturePublicKey(keyBytes)
		}

		// spec/snapshot.md §4.3: node_secrets valid node indices for leaf_count.
		var nodeSecrets: [UInt32: SecretBytes] = [:]
		for (nodeKey, secret) in secretTree.nodeSecrets.entries {
			try MLS.GroupEngine.requireLength(
				secret.wrappedValue.byteCount, expected: hashSize,
				field: "node_secret")
			guard nodeKey < 2 * UInt64(leafCount.value) - 1,
				let node = UInt32(exactly: nodeKey)
			else {
				throw MLS.SnapshotError.inconsistentStore(
					"node_secrets index \(nodeKey) out of range for leaf_count "
						+ "\(leafCount.value)")
			}
			nodeSecrets[node] = secret.wrappedValue
		}
		let restoredTree = MLS.SecretTree.ConsumingSecretTree(
			restoringNodeSecrets: nodeSecrets, leafCount: leafCount)

		var restoredChains:
			[MLS.GroupEngine.MessageSecrets.ChainKey: MLS.KeySchedule.RatchetChain] =
				[:]
		for (packed, chainArchive) in chains.entries {
			let leafValue = packed >> 1
			guard leafValue < UInt64(leafCount.value) else {
				throw MLS.SnapshotError.inconsistentStore(
					"chains leaf \(leafValue) >= leaf_count \(leafCount.value)")
			}
			let chainKey = MLS.GroupEngine.MessageSecrets.ChainKey(
				leaf: MLS.LeafIndex(value: UInt32(leafValue)),
				isHandshake: packed & 1 == 0)
			restoredChains[chainKey] = try chainArchive.restoredChain(
				hashSize: hashSize, aeadKeySize: aeadKeySize,
				aeadNonceSize: aeadNonceSize)
		}

		return MLS.GroupEngine.MessageSecrets(
			groupContext: storeContext, senderDataSecret: senderDataSecret,
			signatureKeys: restoredSignatureKeys, tree: restoredTree,
			chains: restoredChains)
	}
}
