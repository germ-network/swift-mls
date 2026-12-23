import Foundation
import MLSCodec
import MLSExtensions
import MLSKeySchedule
import MLSSecretTree
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes

/// `2^32` — the format's one-past-the-last generation. spec/snapshot.md §4.3:
/// a retired `Chain` sets `head_generation` here (`head_secret` absent). Held as
/// a `UInt64` because it does not fit the in-memory `UInt32` generation counters.
private let generationCeiling: UInt64 = 1 << 32

extension MLS.GroupEngine {
	/// A CBOR **integer**-keyed map, for the `{ + uint => … }` / `{ * uint => … }`
	/// sub-maps of spec/snapshot.md §4. A plain stdlib `[UInt64: V]` cannot be
	/// used: through `Codable` its keys encode as **text** (see
	/// swift-secret-bytes `ArchiveIntegerCodingKey` — stdlib dictionary keys
	/// never conform), and the schema mandates integer keys. This coder routes
	/// every entry through a dynamic `ArchiveIntegerCodingKey`, so the values
	/// (including `SecretField` secrets) ride the archive funnel unchanged.
	///
	/// Decode reads only the integer wire keys the encoder emits. Rejecting the
	/// stray text / negative / duplicate keys a *hostile* archive could carry is
	/// the deferred §8 hostile-decode suite's job, not a round-trip obligation:
	/// this coder's output is post-AEAD-authenticated and integer-keyed by
	/// construction.
	package struct IntegerKeyedMap<Value> {
		package var entries: [UInt64: Value]

		package init(_ entries: [UInt64: Value]) { self.entries = entries }

		/// Dynamic integer coding key. `intValue` is the map entry's key; a
		/// `stringValue`-based construction is refused so a text wire key never
		/// resolves to an entry.
		struct Key: ArchiveIntegerCodingKey {
			let value: UInt64
			init(_ value: UInt64) { self.value = value }
			var intValue: Int? { Int(exactly: value) }
			var stringValue: String { String(value) }
			init?(intValue: Int) {
				guard let value = UInt64(exactly: intValue) else { return nil }
				self.value = value
			}
			init?(stringValue: String) { nil }
		}
	}

	/// A membership's own send state for one epoch (slice 3b): its two send
	/// ratchets, seeded together from one leaf secret and never carrying skipped
	/// keys (own send is strictly sequential). The next generation is NOT stored —
	/// it equals each chain's `head_generation` by construction (own chains never
	/// retire), so a separate counter would be a second wire form for one state.
	package struct OwnSendArchive: Codable, Sendable, Equatable {
		package var handshakeChain: ChainArchive
		package var applicationChain: ChainArchive

		package init(handshakeChain: ChainArchive, applicationChain: ChainArchive) {
			self.handshakeChain = handshakeChain
			self.applicationChain = applicationChain
		}

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case handshakeChain = 0
			case applicationChain = 1
		}
	}

	/// One proposed new leaf key pair in a membership's pending self-Update. The
	/// public key is opaque wire bytes; the secret is the proposed leaf HPKE
	/// private key.
	package struct PendingUpdateEntryArchive: Codable, Sendable, Equatable {
		package var publicKey: Data
		@SecretField package var secret: SecretBytes

		package init(publicKey: Data, secret: SecretBytes) {
			self.publicKey = publicKey
			self.secret = secret
		}

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case publicKey = 0
			case secret = 1
		}
	}

	/// spec/snapshot.md §4.2. `epoch_authenticator` is a plain byte string, not
	/// a `@SecretField`: it is RFC 9420 §8.7's out-of-band comparison value,
	/// non-confidential by design.
	package struct EpochSecretsArchive: Codable, Sendable, Equatable {
		@SecretField package var initSecret: SecretBytes
		@SecretField package var exporterSecret: SecretBytes
		package var epochAuthenticator: Data
		@SecretField package var membershipKey: SecretBytes

		package init(
			initSecret: SecretBytes, exporterSecret: SecretBytes,
			epochAuthenticator: Data, membershipKey: SecretBytes
		) {
			self.initSecret = initSecret
			self.exporterSecret = exporterSecret
			self.epochAuthenticator = epochAuthenticator
			self.membershipKey = membershipKey
		}

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case initSecret = 0
			case exporterSecret = 1
			case epochAuthenticator = 2
			case membershipKey = 3
		}
	}

	/// spec/snapshot.md §4.3. Slice 3b: `chains` now holds **remote** senders'
	/// ratchets only — a local membership's own send ratchet moved to its
	/// `MembershipArchive.ownSend`, so `own_next_generation` (former key 5) is
	/// gone from here.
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

	package struct SecretTreeStateArchive: Codable, Sendable, Equatable {
		package var leafCount: UInt32
		package var nodeSecrets: IntegerKeyedMap<SecretField<SecretBytes>>

		package init(
			leafCount: UInt32, nodeSecrets: IntegerKeyedMap<SecretField<SecretBytes>>
		) {
			self.leafCount = leafCount
			self.nodeSecrets = nodeSecrets
		}

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case leafCount = 0
			case nodeSecrets = 1
		}
	}

	/// spec/snapshot.md §4.3 `Chain`. `headSecret` is a *plain optional* of
	/// `SecretField`, not `@SecretField var … ?`: the wrapper's `Value` must be
	/// `SecretRestorable`, which `Optional<SecretBytes>` is not. Absent
	/// (`nil`) is the retired encoding — `head_generation` is then `2^32`.
	package struct ChainArchive: Codable, Sendable, Equatable {
		package var headGeneration: UInt64
		package var headSecret: SecretField<SecretBytes>?
		package var skipped: IntegerKeyedMap<SkippedKeyArchive>

		package init(
			headGeneration: UInt64, headSecret: SecretField<SecretBytes>?,
			skipped: IntegerKeyedMap<SkippedKeyArchive>
		) {
			self.headGeneration = headGeneration
			self.headSecret = headSecret
			self.skipped = skipped
		}

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case headGeneration = 0
			case headSecret = 1
			case skipped = 2
		}
	}

	/// spec/snapshot.md §4.3 `SkippedKey`. `nonce` is plain: an AEAD nonce is
	/// not confidential (uniqueness, not secrecy, is its requirement), and the
	/// live cache holds it as `Data`.
	package struct SkippedKeyArchive: Codable, Sendable, Equatable {
		@SecretField package var key: SecretBytes
		package var nonce: Data

		package init(key: SecretBytes, nonce: Data) {
			self.key = key
			self.nonce = nonce
		}

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case key = 0
			case nonce = 1
		}
	}

	/// spec/snapshot.md §4.4. Each value < 2^32, so `UInt32` is the exact type.
	package struct RetentionArchive: Codable, Sendable, Equatable {
		package var resumptionPskDepth: UInt32
		package var messageSecretsDepth: UInt32
		package var maxForwardJump: UInt32
		package var maxSkippedKeysPerSender: UInt32

		package init(
			resumptionPskDepth: UInt32, messageSecretsDepth: UInt32,
			maxForwardJump: UInt32, maxSkippedKeysPerSender: UInt32
		) {
			self.resumptionPskDepth = resumptionPskDepth
			self.messageSecretsDepth = messageSecretsDepth
			self.maxForwardJump = maxForwardJump
			self.maxSkippedKeysPerSender = maxSkippedKeysPerSender
		}

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case resumptionPskDepth = 0
			case messageSecretsDepth = 1
			case maxForwardJump = 2
			case maxSkippedKeysPerSender = 3
		}
	}
}

extension MLS.GroupEngine.IntegerKeyedMap: Encodable where Value: Encodable {
	package func encode(to encoder: Encoder) throws {
		var container = encoder.container(keyedBy: Key.self)
		for (key, value) in entries {
			// A key past Int.max would encode as a *text* key (its `intValue`
			// is nil), silently breaking the integer-keyed schema. Refuse it.
			guard Int(exactly: key) != nil else {
				throw MLS.SnapshotError.integerKeyUnrepresentable(key)
			}
			try container.encode(value, forKey: Key(key))
		}
	}
}

extension MLS.GroupEngine.IntegerKeyedMap: Decodable where Value: Decodable {
	package init(from decoder: Decoder) throws {
		let container = try decoder.container(keyedBy: Key.self)
		var entries: [UInt64: Value] = [:]
		for key in container.allKeys {
			entries[key.value] = try container.decode(Value.self, forKey: key)
		}
		self.entries = entries
	}
}

extension MLS.GroupEngine.IntegerKeyedMap: Sendable where Value: Sendable {}
extension MLS.GroupEngine.IntegerKeyedMap: Equatable where Value: Equatable {}

// MARK: - Make and restore

extension MLS.GroupEngine {
	package static func requireLength(_ actual: Int, expected: Int, field: String) throws {
		guard actual == expected else {
			throw MLS.SnapshotError.wrongLength(
				field: field, expected: expected, actual: actual)
		}
	}
}

extension MLS.GroupEngine.ChainArchive {
	package init(_ chain: MLS.KeySchedule.RatchetChain) {
		let skipped = MLS.GroupEngine.IntegerKeyedMap(
			Dictionary(
				uniqueKeysWithValues: chain.skipped.map {
					(
						UInt64($0.key),
						MLS.GroupEngine.SkippedKeyArchive(
							key: $0.value.key, nonce: $0.value.nonce)
					)
				}))
		// spec/snapshot.md §4.3 retirement: a retired chain (no head secret)
		// encodes head_generation = 2^32 with head_secret absent. The in-memory
		// `headGeneration` has wrapped to 0 at retirement, so it is not read
		// here — `headSecret == nil` is the sole retirement signal.
		if let headSecret = chain.headSecret {
			self.init(
				headGeneration: UInt64(chain.headGeneration),
				headSecret: SecretField(wrappedValue: headSecret), skipped: skipped)
		} else {
			self.init(
				headGeneration: generationCeiling, headSecret: nil, skipped: skipped
			)
		}
	}

	package func restoredChain(
		hashSize: Int, aeadKeySize: Int, aeadNonceSize: Int
	) throws -> MLS.KeySchedule.RatchetChain {
		// spec/snapshot.md §4.3: skipped keys MUST be < head_generation. This
		// runs on the on-wire UInt64 head_generation (2^32 for a retired chain)
		// BEFORE it is narrowed to the in-memory UInt32 — checking against the
		// narrowed value would reject every retired chain that carries skipped
		// keys, which is a retired chain's entire purpose.
		var restoredSkipped: [UInt32: (key: SecretBytes, nonce: Data)] = [:]
		for (generation, skippedKey) in skipped.entries {
			guard generation < headGeneration,
				let narrowed = UInt32(exactly: generation)
			else {
				throw MLS.SnapshotError.skippedGenerationNotBelowHead(
					generation: generation, headGeneration: headGeneration)
			}
			try MLS.GroupEngine.requireLength(
				skippedKey.key.byteCount, expected: aeadKeySize,
				field: "skipped.key")
			try MLS.GroupEngine.requireLength(
				skippedKey.nonce.count, expected: aeadNonceSize,
				field: "skipped.nonce")
			restoredSkipped[narrowed] = (key: skippedKey.key, nonce: skippedKey.nonce)
		}

		if let headSecret {
			guard headGeneration < generationCeiling else {
				throw MLS.SnapshotError.malformedChainRetirement(
					headGeneration: headGeneration, headSecretPresent: true)
			}
			try MLS.GroupEngine.requireLength(
				headSecret.wrappedValue.byteCount, expected: hashSize,
				field: "head_secret")
			return MLS.KeySchedule.RatchetChain(
				headGeneration: UInt32(headGeneration),
				headSecret: headSecret.wrappedValue, skipped: restoredSkipped)
		}
		// Retired: head_secret absent ⟹ head_generation MUST be 2^32; the
		// in-memory head_generation is 0 (the wrapped `.max &+ 1`).
		guard headGeneration == generationCeiling else {
			throw MLS.SnapshotError.malformedChainRetirement(
				headGeneration: headGeneration, headSecretPresent: false)
		}
		return MLS.KeySchedule.RatchetChain(
			headGeneration: 0, headSecret: nil, skipped: restoredSkipped)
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

extension MLS.GroupEngine.RetentionArchive {
	package init(narrowing policy: MLS.RetentionPolicy) throws {
		func field(_ value: Int, _ name: String) throws -> UInt32 {
			guard let narrowed = UInt32(exactly: value) else {
				throw MLS.SnapshotError.retentionValueOutOfRange(
					field: name, value: UInt64(clamping: value))
			}
			return narrowed
		}
		self.init(
			resumptionPskDepth: try field(
				policy.resumptionPskDepth, "resumption_psk_depth"),
			messageSecretsDepth: try field(
				policy.messageSecretsDepth, "message_secrets_depth"),
			maxForwardJump: try field(policy.maxForwardJump, "max_forward_jump"),
			maxSkippedKeysPerSender: try field(
				policy.maxSkippedKeysPerSender, "max_skipped_keys_per_sender"))
	}

	package var policy: MLS.RetentionPolicy {
		MLS.RetentionPolicy(
			resumptionPskDepth: Int(resumptionPskDepth),
			messageSecretsDepth: Int(messageSecretsDepth),
			maxForwardJump: Int(maxForwardJump),
			maxSkippedKeysPerSender: Int(maxSkippedKeysPerSender))
	}
}

extension MLS.GroupEngine.EpochSecretsArchive {
	package init(_ secrets: MLS.EpochSecrets) {
		self.init(
			initSecret: secrets.initSecret, exporterSecret: secrets.exporterSecret,
			epochAuthenticator: secrets.epochAuthenticator,
			membershipKey: secrets.membershipKey)
	}

	package func restoredSecrets(hashSize: Int) throws -> MLS.EpochSecrets {
		try MLS.GroupEngine.requireLength(
			initSecret.byteCount, expected: hashSize, field: "init_secret")
		try MLS.GroupEngine.requireLength(
			exporterSecret.byteCount, expected: hashSize, field: "exporter_secret")
		try MLS.GroupEngine.requireLength(
			epochAuthenticator.count, expected: hashSize, field: "epoch_authenticator")
		try MLS.GroupEngine.requireLength(
			membershipKey.byteCount, expected: hashSize, field: "membership_key")
		return MLS.EpochSecrets(
			restoringInitSecret: initSecret, exporterSecret: exporterSecret,
			epochAuthenticator: epochAuthenticator, membershipKey: membershipKey)
	}
}

extension MLS.GroupEngine.OwnSendArchive {
	/// Nil when the state is unseeded, or tagged for another epoch (a live group
	/// resets it on every advance, so that only guards a stale in-memory tag).
	/// Both ratchets seed together, so one missing chain means neither is seeded.
	package init?(seeded state: MLS.Membership.OwnSendState, currentEpoch: UInt64) {
		guard state.epoch == currentEpoch,
			let handshakeChain = state.handshakeChain,
			let applicationChain = state.applicationChain
		else { return nil }
		self.init(
			handshakeChain: MLS.GroupEngine.ChainArchive(handshakeChain),
			applicationChain: MLS.GroupEngine.ChainArchive(applicationChain))
	}

	/// Absent ⟹ the membership had not sent this epoch — a fresh, unseeded state
	/// that re-seeds lazily from the secret tree on its first send. Present ⟹ both
	/// ratchets restored, tagged with the current epoch so the send path resumes
	/// them. The send positions are the restored chains' head generations.
	package static func restoredState(
		from archive: Self?, currentEpoch: UInt64,
		hashSize: Int, aeadKeySize: Int, aeadNonceSize: Int
	) throws -> MLS.Membership.OwnSendState {
		var state = MLS.Membership.OwnSendState(epoch: currentEpoch)
		guard let archive else { return state }
		state.handshakeChain = try archive.handshakeChain.restoredChain(
			hashSize: hashSize, aeadKeySize: aeadKeySize, aeadNonceSize: aeadNonceSize)
		state.applicationChain = try archive.applicationChain.restoredChain(
			hashSize: hashSize, aeadKeySize: aeadKeySize, aeadNonceSize: aeadNonceSize)
		return state
	}
}

extension MLS.GroupEngine.PendingUpdateEntryArchive {
	/// The proposed key pairs keyed by dense index; epoch and node are derived at
	/// restore. An empty set is emitted as absent (never-empty-when-present).
	package static func entries(
		for pending: (
			epoch: UInt64, node: UInt32,
			updates: [(publicKey: MLS.HpkePublicKey, secret: MLS.HpkeSecretKey)]
		)?
	) -> MLS.GroupEngine.IntegerKeyedMap<Self>? {
		guard let pending, !pending.updates.isEmpty else { return nil }
		return MLS.GroupEngine.IntegerKeyedMap(
			Dictionary(
				uniqueKeysWithValues: pending.updates.enumerated().map {
					(
						UInt64($0.offset),
						Self(
							publicKey: $0.element.publicKey.data,
							secret: $0.element.secret.data)
					)
				}))
	}

	/// The set MUST be non-empty and its keys dense `0..<count` (index is
	/// positional, so a sparse key is malformed). Epoch is the current epoch (a
	/// pending Update is cleared on every advance) and the node is `2 · leaf`.
	/// When `secretKeySize` is known, each secret is length-checked against it
	/// (spec/snapshot.md §3.1).
	package static func restoredUpdate(
		from entries: MLS.GroupEngine.IntegerKeyedMap<Self>, leafIndex: MLS.LeafIndex,
		currentEpoch: UInt64, secretKeySize: Int?
	) throws -> (
		epoch: UInt64, node: UInt32,
		updates: [(publicKey: MLS.HpkePublicKey, secret: MLS.HpkeSecretKey)]
	) {
		guard !entries.entries.isEmpty else {
			throw MLS.SnapshotError.unexpectedlyEmpty(field: "pending_update")
		}
		var updates: [(publicKey: MLS.HpkePublicKey, secret: MLS.HpkeSecretKey)] = []
		for index in entries.entries.keys.sorted() {
			guard index == UInt64(updates.count) else {
				throw MLS.SnapshotError.inconsistentStore(
					"pending_update keys are not dense 0..<count (index \(index))"
				)
			}
			let entry = entries.entries[index]!
			if let secretKeySize {
				try MLS.GroupEngine.requireLength(
					entry.secret.byteCount, expected: secretKeySize,
					field: "pending_update.secret")
			}
			updates.append(
				(
					publicKey: MLS.HpkePublicKey(entry.publicKey),
					secret: try MLS.HpkeSecretKey(entry.secret)
				))
		}
		return (epoch: currentEpoch, node: 2 * leafIndex.value, updates: updates)
	}
}

extension MLS.GroupEngine.SecretTreeStateArchive {
	/// The Exporter Tree as its surviving node-secret frontier — never the root,
	/// so a component consumed before archiving stays unrecoverable.
	package init(exporterTree: MLS.Extensions.ExporterTree) {
		self.init(
			leafCount: MLS.Extensions.ExporterTree.leafCount.value,
			nodeSecrets: MLS.GroupEngine.IntegerKeyedMap(
				Dictionary(
					uniqueKeysWithValues: exporterTree.frontier.map {
						(
							UInt64($0.key),
							SecretField(wrappedValue: $0.value)
						)
					})))
	}

	package func restoredExporterTree(hashSize: Int) throws -> MLS.Extensions.ExporterTree {
		guard leafCount == MLS.Extensions.ExporterTree.leafCount.value else {
			throw MLS.SnapshotError.inconsistentStore(
				"exporter_tree leaf_count \(leafCount) is not 2^16")
		}
		let nodeBound = 2 * MLS.Extensions.ExporterTree.leafCount.value - 1
		var frontier: [UInt32: SecretBytes] = [:]
		for (node, secret) in nodeSecrets.entries {
			try MLS.GroupEngine.requireLength(
				secret.wrappedValue.byteCount, expected: hashSize,
				field: "exporter_tree node_secret")
			guard node < UInt64(nodeBound) else {
				throw MLS.SnapshotError.inconsistentStore(
					"exporter_tree node index \(node) outside a 2^16-leaf tree")
			}
			frontier[UInt32(node)] = secret.wrappedValue
		}
		return MLS.Extensions.ExporterTree(restoringFrontier: frontier)
	}
}

// MARK: - Retention-windowed maps

/// The oldest epoch a `depth`-bounded window retains at `epoch` (saturating
/// at 0), matching the live pruning floors.
private func retentionFloor(epoch: UInt64, depth: UInt64) -> UInt64 {
	epoch >= depth ? epoch - depth : 0
}

extension MLS.GroupEngine {
	/// The resumption PSKs within the retention window.
	package static func resumptionPskArchive(
		_ psks: [UInt64: SecretBytes], epoch: UInt64, policy: MLS.RetentionPolicy
	) -> IntegerKeyedMap<SecretField<SecretBytes>> {
		let floor = retentionFloor(epoch: epoch, depth: UInt64(policy.resumptionPskDepth))
		return IntegerKeyedMap(
			psks.filter { $0.key >= floor }.mapValues { SecretField(wrappedValue: $0) })
	}

	/// spec/snapshot.md §4.1.1 key 4: within the retention window, never empty,
	/// current epoch always retained.
	package static func restoredResumptionPsks(
		from map: IntegerKeyedMap<SecretField<SecretBytes>>, epoch: UInt64,
		retention: RetentionArchive, hashSize: Int
	) throws -> [UInt64: SecretBytes] {
		guard !map.entries.isEmpty else {
			throw MLS.SnapshotError.unexpectedlyEmpty(field: "resumption_psks")
		}
		let floor = retentionFloor(
			epoch: epoch, depth: UInt64(retention.resumptionPskDepth))
		var psks: [UInt64: SecretBytes] = [:]
		for (epochKey, secret) in map.entries {
			try requireLength(
				secret.wrappedValue.byteCount, expected: hashSize,
				field: "resumption_psk")
			guard epochKey <= epoch, epochKey >= floor else {
				throw MLS.SnapshotError.inconsistentStore(
					"resumption_psk epoch \(epochKey) outside window [\(floor), \(epoch)]"
				)
			}
			psks[epochKey] = secret.wrappedValue
		}
		guard psks[epoch] != nil else {
			throw MLS.SnapshotError.inconsistentStore(
				"resumption_psks missing current epoch \(epoch)")
		}
		return psks
	}

	/// Message secrets are pruned lazily by the live layer, so after a depth
	/// decrease the live map can hold epochs outside the window, which restore
	/// rejects; only the window-conformant subset is archived.
	package static func messageSecretsArchive(
		_ stores: [UInt64: MessageSecrets], epoch: UInt64, policy: MLS.RetentionPolicy
	) throws -> IntegerKeyedMap<MessageSecretStoreArchive> {
		let floor = retentionFloor(epoch: epoch, depth: UInt64(policy.messageSecretsDepth))
		return IntegerKeyedMap(
			try stores.filter { $0.key >= floor }.mapValues {
				try MessageSecretStoreArchive($0)
			})
	}

	/// spec/snapshot.md §4.1.1 key 5: epochs at most the current one and within
	/// depth, never empty, current epoch always present.
	package static func restoredMessageSecrets(
		from map: IntegerKeyedMap<MessageSecretStoreArchive>, context: MLS.GroupContext,
		contextBytes: Data, retention: RetentionArchive,
		hashSize: Int, aeadKeySize: Int, aeadNonceSize: Int
	) throws -> [UInt64: MessageSecrets] {
		guard !map.entries.isEmpty else {
			throw MLS.SnapshotError.unexpectedlyEmpty(field: "message_secrets")
		}
		let floor = retentionFloor(
			epoch: context.epoch, depth: UInt64(retention.messageSecretsDepth))
		var stores: [UInt64: MessageSecrets] = [:]
		for (epochKey, storeArchive) in map.entries {
			guard epochKey <= context.epoch, epochKey >= floor else {
				throw MLS.SnapshotError.inconsistentStore(
					"message_secrets epoch \(epochKey) outside window "
						+ "[\(floor), \(context.epoch)]")
			}
			stores[epochKey] = try storeArchive.restoredStore(
				epoch: epochKey, topLevel: context,
				topLevelContextBytes: contextBytes,
				hashSize: hashSize, aeadKeySize: aeadKeySize,
				aeadNonceSize: aeadNonceSize)
		}
		guard stores[context.epoch] != nil else {
			throw MLS.SnapshotError.inconsistentStore(
				"message_secrets missing current epoch \(context.epoch)")
		}
		return stores
	}
}

// MARK: - Core and membership sections

extension MLS.GroupEngine {
	/// The member-agnostic section of a group snapshot (spec/snapshot.md
	/// §4.1.1): every field identical across a group's local memberships.
	/// `ratchetTree` holds the profile's TLS tree encoding; everything else
	/// is profile-independent.
	package struct CoreArchive: Codable, Sendable, Equatable {
		package var groupContext: Data
		package var ratchetTree: Data
		package var interimTranscriptHash: Data
		package var epochSecrets: EpochSecretsArchive
		package var resumptionPsks: IntegerKeyedMap<SecretField<SecretBytes>>
		package var messageSecrets: IntegerKeyedMap<MessageSecretStoreArchive>
		package var retention: RetentionArchive
		/// spec/snapshot.md §4.5 defines no config keys, so this is always
		/// absent. It is optional only so a *present* config section is decoded
		/// and then rejected at restore rather than silently ignored.
		package var config: SnapshotConfig?
		/// draft-ietf-mls-extensions-08 §4.4 Exporter Tree (spec/snapshot.md
		/// §4.6): the current epoch's consuming tree as its surviving
		/// node-secret frontier, never the `application_export_secret` root, so
		/// a component consumed before archiving stays unrecoverable (RFC 9420
		/// §9.2 forward secrecy). Its `leafCount` is always 2^16. Absent only in
		/// a migration source predating the exporter tree; then the group has
		/// none until it advances an epoch.
		package var exporterTree: SecretTreeStateArchive?

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case groupContext = 0
			case ratchetTree = 1
			case interimTranscriptHash = 2
			case epochSecrets = 3
			case resumptionPsks = 4
			case messageSecrets = 5
			case retention = 6
			case config = 7
			case exporterTree = 8
		}

		package init(
			groupContext: Data, ratchetTree: Data, interimTranscriptHash: Data,
			epochSecrets: EpochSecretsArchive,
			resumptionPsks: IntegerKeyedMap<SecretField<SecretBytes>>,
			messageSecrets: IntegerKeyedMap<MessageSecretStoreArchive>,
			retention: RetentionArchive, config: SnapshotConfig?,
			exporterTree: SecretTreeStateArchive?
		) {
			self.groupContext = groupContext
			self.ratchetTree = ratchetTree
			self.interimTranscriptHash = interimTranscriptHash
			self.epochSecrets = epochSecrets
			self.resumptionPsks = resumptionPsks
			self.messageSecrets = messageSecrets
			self.retention = retention
			self.config = config
			self.exporterTree = exporterTree
		}
	}

	/// One local membership's section (spec/snapshot.md §4.1.2): its HPKE
	/// secret keys along its own direct path, its pending self-Update and its
	/// own send ratchets. The leaf index is held by the enclosing snapshot.
	///
	/// `pendingUpdate` is the set of proposed new leaf key pairs (the
	/// committer, not the proposer, picks which lands), keyed by dense index
	/// `0..<count`. Its epoch and own-leaf node are not stored: a pending
	/// Update is cleared on every advance, so its epoch is the current one,
	/// and its node is `2 · leaf`. Absent when none is outstanding; never
	/// empty when present.
	package struct MembershipArchive: Codable, Sendable, Equatable {
		package var treeSecretKeys: IntegerKeyedMap<SecretField<SecretBytes>>
		package var pendingUpdate: IntegerKeyedMap<PendingUpdateEntryArchive>?
		/// The membership's own send ratchets for the current epoch
		/// (spec/snapshot.md §4.1.2 `own_send`). Absent when it has not sent
		/// this epoch (restore re-seeds lazily from the secret tree); present
		/// implies both ratchets seeded.
		package var ownSend: OwnSendArchive?

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case treeSecretKeys = 0
			case pendingUpdate = 1
			case ownSend = 2
		}

		package init(
			treeSecretKeys: IntegerKeyedMap<SecretField<SecretBytes>>,
			pendingUpdate: IntegerKeyedMap<PendingUpdateEntryArchive>?,
			ownSend: OwnSendArchive?
		) {
			self.treeSecretKeys = treeSecretKeys
			self.pendingUpdate = pendingUpdate
			self.ownSend = ownSend
		}
	}

	/// Reads only the top-level `format` (key 0), so restore can dispatch
	/// before committing to a schema (spec/snapshot.md §5). Under §3's
	/// strictly-increasing-keys rule it is always the first map entry.
	package struct FormatProbe: Decodable {
		package var format: UInt64

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case format = 0
		}
	}

	/// Empty by design (spec/snapshot.md §4.5). It only makes a present
	/// config section decodable so restore can reject it.
	package struct SnapshotConfig: Codable, Sendable, Equatable {
		package init() {}
	}
}

extension MLS.GroupEngine.CoreArchive {
	/// The core section of `core`, with `ratchetTree` already in the
	/// profile's TLS tree encoding. Only retention-window epochs are kept.
	/// Throws ``MLS/GroupError/exporterTreeUnavailable`` when the current
	/// epoch has no Exporter Tree.
	package init<P>(_ core: MLS.GroupEngine.Core<P>, ratchetTree: Data) throws {
		guard let currentExporterTree = core.exporterTrees[core.context.epoch] else {
			throw MLS.GroupError.exporterTreeUnavailable
		}
		self.init(
			groupContext: try core.context.mlsEncoded(),
			ratchetTree: ratchetTree,
			interimTranscriptHash: core.interimTranscriptHash,
			epochSecrets: MLS.GroupEngine.EpochSecretsArchive(core.epoch),
			resumptionPsks: MLS.GroupEngine.resumptionPskArchive(
				core.resumptionPsks, epoch: core.context.epoch,
				policy: core.retention),
			messageSecrets: try MLS.GroupEngine.messageSecretsArchive(
				core.messageSecrets, epoch: core.context.epoch,
				policy: core.retention),
			retention: try MLS.GroupEngine.RetentionArchive(narrowing: core.retention),
			config: nil,
			exporterTree: MLS.GroupEngine.SecretTreeStateArchive(
				exporterTree: currentExporterTree))
	}

	/// Validates this section (spec/snapshot.md §4.1.1, §4.3) and builds the
	/// engine state. `tree` decodes `ratchetTree` into the profile's tree and
	/// resolves its member roster; it runs after the epoch secrets and before
	/// the retained epochs, the format-2 restore order. `provider` backs only
	/// the length checks and the suite match, never a cryptographic operation.
	package func restoredCore<P>(
		using provider: any MLS.CipherSuiteProvider,
		tree: (_ ratchetTree: Data) throws -> (
			tree: MLS.TreeKEM.RatchetTree<P.Slot>,
			memberViews: [MLS.LeafIndex: MLS.GroupEngine.LeafView<P.Slot>]
		)
	) throws -> MLS.GroupEngine.Core<P> {
		guard config == nil else {
			throw MLS.SnapshotError.unexpectedConfig
		}

		let context = try MLS.GroupContext(mlsEncoded: groupContext)
		try context.requireEpoch(below: MLS.GroupContext.restoreEpochLimit)
		guard provider.cipherSuite == context.cipherSuite else {
			throw MLS.SnapshotError.cipherSuiteMismatch
		}
		let nh = provider.hashSize
		let nk = provider.aeadKeySize
		let nn = provider.aeadNonceSize

		try MLS.GroupEngine.requireLength(
			interimTranscriptHash.count, expected: nh, field: "interim_transcript_hash")
		let epoch = try epochSecrets.restoredSecrets(hashSize: nh)

		let (restoredTree, memberViews) = try tree(ratchetTree)

		let resumptionPsks = try MLS.GroupEngine.restoredResumptionPsks(
			from: self.resumptionPsks, epoch: context.epoch, retention: retention,
			hashSize: nh)
		let messageSecrets = try MLS.GroupEngine.restoredMessageSecrets(
			from: self.messageSecrets, context: context, contextBytes: groupContext,
			retention: retention, hashSize: nh, aeadKeySize: nk, aeadNonceSize: nn)

		var core = MLS.GroupEngine.Core<P>(
			context: context, tree: restoredTree, memberViews: memberViews,
			interimTranscriptHash: interimTranscriptHash, epoch: epoch,
			retention: retention.policy, resumptionPsks: resumptionPsks,
			messageSecrets: messageSecrets)

		// spec/snapshot.md §4.6: rebuild the Exporter Tree from its persisted
		// frontier, never a root, so consumed-component deletions survive the
		// round-trip. Absent only in a migration source that predates it; the
		// group then has none until it advances an epoch.
		if let exporterTree {
			core.exporterTrees = [
				context.epoch: try exporterTree.restoredExporterTree(hashSize: nh)
			]
		}
		return core
	}
}

extension MLS.GroupEngine.MembershipArchive {
	/// The section of `membership` for `currentEpoch`; its own send ratchets
	/// are omitted when unseeded or tagged for another epoch.
	package init(_ membership: MLS.Membership, currentEpoch: UInt64) {
		self.init(
			treeSecretKeys: MLS.GroupEngine.IntegerKeyedMap(
				Dictionary(
					uniqueKeysWithValues: membership.secretKeys.map {
						(
							UInt64($0.key),
							SecretField(wrappedValue: $0.value.data)
						)
					})),
			pendingUpdate: MLS.GroupEngine.PendingUpdateEntryArchive.entries(
				for: membership.pendingUpdate),
			ownSend: MLS.GroupEngine.OwnSendArchive(
				seeded: membership.ownSend, currentEpoch: currentEpoch))
	}

	/// Validates this section against `tree` (spec/snapshot.md §4.1.2): the
	/// leaf at `leafKey` is a non-blank member, every secret key lies on its
	/// direct path at a non-blank node, and every length matches `provider`.
	/// `leafKey` is wider than a leaf index so a key at or above 2^32 is
	/// rejected rather than narrowed.
	package func restoredMembership<Slot>(
		leafKey: UInt64, tree: MLS.TreeKEM.RatchetTree<Slot>, currentEpoch: UInt64,
		using provider: any MLS.CipherSuiteProvider
	) throws -> MLS.Membership {
		// `leaf(at:)` computes `2 * index` as a trapping UInt32 multiply, so an
		// out-of-range key is rejected first (decode never traps).
		guard leafKey < UInt64(tree.leafCount.value) else {
			throw MLS.SnapshotError.myLeafIndexBlank(UInt32(clamping: leafKey))
		}
		let leafIndex = MLS.LeafIndex(value: UInt32(leafKey))
		guard tree.leaf(at: leafIndex) != nil else {
			throw MLS.SnapshotError.myLeafIndexBlank(leafIndex.value)
		}
		let nsk = provider.hpkeSecretKeySize
		let secretKeys = try restoredTreeSecretKeys(
			myLeafIndex: leafIndex, tree: tree, nsk: nsk)
		let pendingUpdate = try pendingUpdate.map {
			try MLS.GroupEngine.PendingUpdateEntryArchive.restoredUpdate(
				from: $0, leafIndex: leafIndex, currentEpoch: currentEpoch,
				secretKeySize: nsk)
		}
		let ownSend = try MLS.GroupEngine.OwnSendArchive.restoredState(
			from: ownSend, currentEpoch: currentEpoch, hashSize: provider.hashSize,
			aeadKeySize: provider.aeadKeySize, aeadNonceSize: provider.aeadNonceSize)
		return MLS.Membership(
			leafIndex: leafIndex, secretKeys: secretKeys, pendingUpdate: pendingUpdate,
			ownSend: ownSend)
	}

	/// spec/snapshot.md §4.1.2 key 0: node indices lie on the member's own
	/// direct path (own leaf included) at non-blank nodes, never empty. When
	/// `nsk` is given each secret is length-checked against it (§3.1).
	private func restoredTreeSecretKeys<Slot>(
		myLeafIndex: MLS.LeafIndex, tree: MLS.TreeKEM.RatchetTree<Slot>, nsk: Int?
	) throws -> [UInt32: MLS.HpkeSecretKey] {
		guard !treeSecretKeys.entries.isEmpty else {
			throw MLS.SnapshotError.unexpectedlyEmpty(field: "tree_secret_keys")
		}
		let ownLeafNode = 2 * myLeafIndex.value
		var onDirectPath: Set<UInt32> = [ownLeafNode]
		for step in MLS.TreeMath.directPath(from: ownLeafNode, leafCount: tree.leafCount) {
			onDirectPath.insert(step.path)
		}
		var secretKeys: [UInt32: MLS.HpkeSecretKey] = [:]
		for (nodeKey, secret) in treeSecretKeys.entries {
			guard let node = UInt32(exactly: nodeKey), onDirectPath.contains(node)
			else {
				throw MLS.SnapshotError.treeSecretKeyOffDirectPath(
					node: UInt32(clamping: nodeKey))
			}
			let occupied =
				MLS.TreeMath.isLeaf(node)
				? tree.leaf(at: MLS.LeafIndex(value: node / 2)) != nil
				: tree.parent(at: node) != nil
			guard occupied else {
				throw MLS.SnapshotError.treeSecretKeyOffDirectPath(node: node)
			}
			if let nsk {
				try MLS.GroupEngine.requireLength(
					secret.wrappedValue.byteCount, expected: nsk,
					field: "tree_secret_keys")
			}
			secretKeys[node] = try MLS.HpkeSecretKey(secret.wrappedValue)
		}
		return secretKeys
	}
}
