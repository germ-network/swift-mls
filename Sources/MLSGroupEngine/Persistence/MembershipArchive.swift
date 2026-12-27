import Foundation
import MLSCodec
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes

extension MLS.GroupEngine {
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

extension MLS.GroupEngine {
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

extension MLS.GroupEngine {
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
