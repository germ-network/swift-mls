import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSGroupEngine
import MLSSecretTree
import MLSTreeKEM
import MLSTreeMath
import SecretBytes

extension MLS.RFC9420.Group {
	typealias OwnSendArchive = MLS.GroupEngine.OwnSendArchive
	typealias PendingUpdateEntryArchive = MLS.GroupEngine.PendingUpdateEntryArchive
	typealias EpochSecretsArchive = MLS.GroupEngine.EpochSecretsArchive
	typealias MessageSecretStoreArchive = MLS.GroupEngine.MessageSecretStoreArchive
	typealias SecretTreeStateArchive = MLS.GroupEngine.SecretTreeStateArchive
	typealias ChainArchive = MLS.GroupEngine.ChainArchive
	typealias SkippedKeyArchive = MLS.GroupEngine.SkippedKeyArchive
	typealias RetentionArchive = MLS.GroupEngine.RetentionArchive
}

extension MLS.RFC9420.Group {
	// MARK: - Schema (spec/snapshot.md §4)

	/// The persisted state of one `MLS.RFC9420` group — the `Snapshot` archive
	/// (spec/snapshot.md §4.1: format 2 is the native shape; §4.7 the decode-only
	/// format 1), a `Codable` value with secrets carried as
	/// `@SecretField`. The API vends this type (design decision D10): a consumer
	/// either composes it into its own archive or seals the standalone
	/// `SecretArchive` from `archive()`. Sealing is out of this format's scope
	/// (spec/snapshot.md §7): the library never holds a key for its own state.
	///
	/// **Format 2** (D18, the client-aware shape): a client-agnostic `core` plus
	/// one `MembershipArchive` per local membership, keyed by leaf index — each
	/// with its own tree-path secret keys and pending self-Update. `makeSnapshot`
	/// always emits format 2. Format 1 (the flat, single-membership
	/// `SnapshotFormat1`) is retained **decode-only**, for archives produced
	/// before the split — chiefly the deployed `export_for_swift()` migration
	/// source (#49); a format-1 archive restores to a group with exactly one
	/// membership and, having no `pending_updates` field, never an outstanding
	/// self-Update.
	public struct Snapshot: Codable, Sendable, Equatable {
		var format: UInt64
		var core: CoreArchive
		/// One entry per local membership, keyed by leaf index (membership
		/// identity, D18). Never empty — a group with no local membership is not a
		/// thing a client holds; restore rejects an empty map and the composite
		/// `init(core:memberships:)` has a matching precondition.
		var memberships: MLS.RFC9420.IntegerKeyedMap<MembershipArchive>

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case format = 0
			case core = 1
			case memberships = 2
		}
	}

	/// The client-agnostic half of the schema (D18 / `GroupCore`): every field
	/// identical across a group's local memberships. Coding keys are its own,
	/// independent of `SnapshotFormat1`'s flat numbering.
	struct CoreArchive: Codable, Sendable, Equatable {
		var groupContext: Data
		var ratchetTree: Data
		var interimTranscriptHash: Data
		var epochSecrets: EpochSecretsArchive
		var resumptionPsks: MLS.RFC9420.IntegerKeyedMap<SecretField<SecretBytes>>
		var messageSecrets: MLS.RFC9420.IntegerKeyedMap<MessageSecretStoreArchive>
		var retention: RetentionArchive
		/// spec/snapshot.md §4.5 defines no config keys for format 1, and format 2
		/// carries none either, so this is always absent. Modeled as an optional
		/// purely so a *present* config section is decoded (and then rejected at
		/// restore) rather than silently ignored.
		var config: SnapshotConfig?
		/// draft-ietf-mls-extensions-08 §4.4 Exporter Tree (`spec/snapshot.md`
		/// §4.6): the current epoch's *consuming* tree persisted as its surviving
		/// node-secret frontier — never the `application_export_secret` root, so a
		/// component consumed before archiving stays unrecoverable (RFC 9420 §9.2
		/// forward secrecy). Reuses `SecretTreeStateArchive`; its `leafCount` is
		/// always 2^16. Absent only in a migration source predating the exporter
		/// tree (see restore) — then the group has none and `safeExportSecret`
		/// throws until it advances an epoch (FS-safe: nothing re-derivable).
		var exporterTree: SecretTreeStateArchive?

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
	}

	/// One local membership's per-client state (D18 / `Membership`): its HPKE
	/// secret keys along its own direct path, and its pending self-Update. The
	/// leaf index is the map key in `Snapshot.memberships`, so it is not repeated
	/// here.
	///
	/// `pendingUpdate` is the set of proposed new leaf key pairs directly (a set —
	/// the committer, not the proposer, picks which lands), keyed by dense index
	/// `0..<count`. The epoch and own-leaf node the live tuple also carries are
	/// NOT stored: both are derivable at restore — the epoch is the current epoch
	/// (a pending Update is cleared on every advance, so it is only ever valid for
	/// `group_context.epoch`), and the node is `2 · leaf`. Absent when none is
	/// outstanding; never empty when present.
	struct MembershipArchive: Codable, Sendable, Equatable {
		var treeSecretKeys: MLS.RFC9420.IntegerKeyedMap<SecretField<SecretBytes>>
		var pendingUpdate: MLS.RFC9420.IntegerKeyedMap<PendingUpdateEntryArchive>?
		/// This membership's own send ratchets for the current epoch
		/// (spec/snapshot.md §4.1.2 `own_send`). Absent when the membership
		/// has not sent this epoch (restore re-seeds lazily from the secret tree);
		/// present ⟹ both ratchets seeded. Like `pendingUpdate`, its epoch is not
		/// stored — it is the group's current epoch by construction.
		var ownSend: OwnSendArchive?

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case treeSecretKeys = 0
			case pendingUpdate = 1
			case ownSend = 2
		}
	}

	/// Reads just the `format` field so `restore(from archive:)` can dispatch to
	/// the matching decode without first committing to a struct shape. `format`
	/// is key 0, so under spec/snapshot.md §3's strictly-increasing-keys rule it
	/// is always the FIRST entry of the top-level map: the §5 dispatch is "read
	/// the first entry, select the schema, then decode the whole item strictly
	/// under it." This probe is the "read the first entry" step. When §8's
	/// hostile-decode strictness lands (which makes any unknown map key an
	/// error), this becomes a below-struct peek of that first entry rather than a
	/// struct decode — no exemption from the strictness, because it never decodes
	/// the rest of the map.
	struct FormatProbe: Decodable {
		var format: UInt64
		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case format = 0
		}
	}

	/// The flat, single-membership **format 1** schema, retained decode-only
	/// (spec/snapshot.md §4.7). `makeSnapshot` no longer emits it; it is
	/// the shape of archives produced before the D18 client-aware split, chiefly
	/// the deployed `export_for_swift()` migration source (#49). A format-1
	/// archive restores to a group with exactly one membership (its `myLeafIndex`
	/// / `treeSecretKeys`) and — having no `pending_updates` field — never one
	/// with an outstanding self-Update.
	struct SnapshotFormat1: Codable, Sendable, Equatable {
		var format: UInt64
		var groupContext: Data
		var ratchetTree: Data
		var interimTranscriptHash: Data
		var myLeafIndex: UInt32
		var epochSecrets: EpochSecretsArchive
		var treeSecretKeys: MLS.RFC9420.IntegerKeyedMap<SecretField<SecretBytes>>
		var resumptionPsks: MLS.RFC9420.IntegerKeyedMap<SecretField<SecretBytes>>
		var messageSecrets: MLS.RFC9420.IntegerKeyedMap<MessageSecretStoreFormat1Archive>
		var retention: RetentionArchive
		var config: SnapshotConfig?
		var exporterTree: SecretTreeStateArchive?

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case format = 0
			case groupContext = 1
			case ratchetTree = 2
			case interimTranscriptHash = 3
			case myLeafIndex = 4
			case epochSecrets = 5
			case treeSecretKeys = 6
			case resumptionPsks = 7
			case messageSecrets = 8
			case retention = 9
			case config = 10
			case exporterTree = 11
		}
	}

	/// Format 1's per-epoch store (spec/snapshot.md §4.7): §4.3's fields plus the
	/// **required** `own_next_generation` (key 5) the mls-rs emitter includes,
	/// which format 2's `MessageSecretStoreArchive` does not model. Decode-only;
	/// `restoreFormat1` cross-checks key 5 against the own-leaf chains and then
	/// maps this onto the format-2 store, dropping both key 5 and the own-leaf
	/// chains (own send is per-`Membership` in format 2, re-seeded lazily).
	struct MessageSecretStoreFormat1Archive: Codable, Sendable, Equatable {
		var groupContext: Data
		@SecretField var senderDataSecret: SecretBytes
		var signatureKeys: MLS.RFC9420.IntegerKeyedMap<Data>
		var secretTree: SecretTreeStateArchive
		var chains: MLS.RFC9420.IntegerKeyedMap<ChainArchive>
		var ownNextGeneration: OwnNextGenerationArchive

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case groupContext = 0
			case senderDataSecret = 1
			case signatureKeys = 2
			case secretTree = 3
			case chains = 4
			case ownNextGeneration = 5
		}
	}

	/// Format 1's `own_next_generation` (spec/snapshot.md §4.7 key 5): the
	/// sender's own next handshake and application send positions. Cross-checked
	/// against the own-leaf chains at restore, then discarded.
	struct OwnNextGenerationArchive: Codable, Sendable, Equatable {
		var handshake: UInt64
		var application: UInt64

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case handshake = 0
			case application = 1
		}
	}

	/// Empty by design (spec/snapshot.md §4.5). Its only job is to make a
	/// *present* config section decodable so restore can reject it.
	struct SnapshotConfig: Codable, Sendable, Equatable {}
}

// MARK: - Encode

extension MLS.RFC9420.Group {
	/// Builds the format-2 `Snapshot` of this group's current state (D18): a
	/// client-agnostic `core` plus one entry per local membership, keyed by leaf
	/// index. Unlike format 1, it persists *every* local membership and each
	/// membership's pending self-Update, so neither N > 1 nor an outstanding
	/// self-Update is refused — the format-1 `multipleMembershipsUnsupported` /
	/// `pendingUpdatesUnsupported` guards are gone.
	public func makeSnapshot() throws -> Snapshot {
		var treeWriter = MLS.Writer()
		try treeWriter.encodeVector(try tree.nodes)

		// Prune to the current retention window before emitting. `messageSecrets`
		// is pruned lazily by the live layer (only on epoch entry), so after a
		// `messageSecretsDepth` decrease it can transiently hold epochs outside
		// the window — which restore rejects per spec/snapshot.md §4.1.1 key 5.
		// Emitting the window-conformant subset realizes the retention policy the
		// caller set and keeps the snapshot self-consistent. `resumptionPsks` is
		// already window-pruned on the policy change; filtering it here is a
		// defensive no-op for uniformity. The current epoch is always ≥ floor, so
		// the never-empty / current-epoch-present invariants hold.
		let resumptionFloor = Self.retentionFloor(
			epoch: context.epoch, depth: UInt64(retention.resumptionPskDepth))
		let messageFloor = Self.retentionFloor(
			epoch: context.epoch, depth: UInt64(retention.messageSecretsDepth))
		let resumptionPsksMap = MLS.RFC9420.IntegerKeyedMap(
			Dictionary(
				uniqueKeysWithValues: self.resumptionPsks
					.filter { $0.key >= resumptionFloor }
					.map {
						(
							UInt64($0.key),
							SecretField(wrappedValue: $0.value)
						)
					}))
		let messageSecretsMap = MLS.RFC9420.IntegerKeyedMap(
			try self.messageSecrets
				.filter { $0.key >= messageFloor }
				.mapValues { try MessageSecretStoreArchive($0) })

		// The current epoch's Exporter Tree, persisted as its surviving frontier
		// (never the root) — installed on every epoch-entry path, so present here.
		guard let currentExporterTree = exporterTrees[context.epoch] else {
			throw MLS.RFC9420.GroupError.exporterTreeUnavailable
		}
		let exporterTreeArchive = SecretTreeStateArchive(exporterTree: currentExporterTree)

		let core = CoreArchive(
			groupContext: try context.mlsEncoded(),
			ratchetTree: treeWriter.data,
			interimTranscriptHash: interimTranscriptHash,
			epochSecrets: EpochSecretsArchive(epoch),
			resumptionPsks: resumptionPsksMap,
			messageSecrets: messageSecretsMap,
			retention: try RetentionArchive(narrowing: retention),
			config: nil,
			exporterTree: exporterTreeArchive)

		// One entry per local membership, keyed by leaf index (membership
		// identity). `uniqueKeysWithValues` would trap on a duplicate leaf, which
		// the composite invariant forbids (a live `Group` never holds two
		// memberships on one leaf).
		let membershipsMap = MLS.RFC9420.IntegerKeyedMap(
			Dictionary(
				uniqueKeysWithValues: memberships.map {
					(
						UInt64($0.leafIndex.value),
						Self.makeMembershipArchive(
							$0, currentEpoch: context.epoch)
					)
				}))

		return Snapshot(format: 2, core: core, memberships: membershipsMap)
	}

	/// One membership's per-client archive: its tree-path secret keys, its
	/// pending self-Update (index-keyed entries, absent when none is outstanding),
	/// and its own send ratchets for `currentEpoch` (absent when unseeded, or when
	/// tagged for another epoch — a live group's `ownSend` is reset to the current
	/// epoch on every advance, so that only guards a stale in-memory tag).
	private static func makeMembershipArchive(
		_ membership: MLS.RFC9420.Membership, currentEpoch: UInt64
	) -> MembershipArchive {
		let treeSecretKeysMap = MLS.RFC9420.IntegerKeyedMap(
			Dictionary(
				uniqueKeysWithValues: membership.secretKeys.map {
					(UInt64($0.key), SecretField(wrappedValue: $0.value.data))
				}))
		return MembershipArchive(
			treeSecretKeys: treeSecretKeysMap,
			pendingUpdate: PendingUpdateEntryArchive.entries(
				for: membership.pendingUpdate),
			ownSend: OwnSendArchive(
				seeded: membership.ownSend, currentEpoch: currentEpoch))
	}

	/// The standalone artifact convenience of D10: the `Snapshot` encoded into a
	/// `SecretArchive` held entirely in zeroizing storage. The consumer seals it
	/// (`SecretArchive.seal`) at its own boundary.
	public func archive() throws -> SecretArchive {
		try SecretArchive(encoding: makeSnapshot())
	}

	/// The oldest epoch a `depth`-bounded window retains at `epoch` (saturating
	/// at 0). Mirrors the live pruning floors (`pruneResumptionPsks`,
	/// `installMessageSecrets`) so encode, decode, and the live layer agree.
	private static func retentionFloor(epoch: UInt64, depth: UInt64) -> UInt64 {
		epoch >= depth ? epoch - depth : 0
	}
}

// MARK: - Decode / restore

extension MLS.RFC9420.Group {
	/// Restores a group from a `SecretArchive` (as produced by `archive()`, or
	/// opened from a sealed blob by the consumer). `provider` must back the
	/// suite named in the snapshot's `group_context`; it is used only for the
	/// §3.1 length checks and suite match, never for a cryptographic operation
	/// at decode (spec/snapshot.md §4.1.1). A context epoch at or above
	/// ``GroupContext/restoreEpochLimit`` throws
	/// ``MLS/RFC9420/GroupError/epochOutOfRange(_:)``.
	public static func restore(
		from archive: SecretArchive, _ provider: any MLS.CipherSuiteProvider
	) throws -> MLS.RFC9420.Group {
		// Dispatch on `format` without first committing to a struct shape — the
		// two formats share only key 0. spec/snapshot.md §5: an unknown format is
		// a decode error, never a silent reinterpretation.
		let format = try archive.decode(FormatProbe.self).format
		switch format {
		case 1:
			return try restoreFormat1(
				try archive.decode(SnapshotFormat1.self), provider)
		case 2:
			return try restore(from: try archive.decode(Snapshot.self), provider)
		default:
			throw MLS.RFC9420.SnapshotError.unsupportedFormat(format)
		}
	}

	/// Restores a group from a decoded **format 2** `Snapshot` (D18): validates
	/// the core section (spec/snapshot.md §4.1.1/§4.3 cross-consistency MUSTs)
	/// and each membership, then composes them. Every failure is a thrown
	/// `SnapshotError` (or a propagated codec/tree error), never a trap. A
	/// context epoch at or above ``GroupContext/restoreEpochLimit`` throws
	/// ``MLS/RFC9420/GroupError/epochOutOfRange(_:)``.
	public static func restore(
		from snapshot: Snapshot, _ provider: any MLS.CipherSuiteProvider
	) throws -> MLS.RFC9420.Group {
		guard snapshot.format == 2 else {
			throw MLS.RFC9420.SnapshotError.unsupportedFormat(snapshot.format)
		}
		let (core, tree, context) = try restoreCore(snapshot.core, provider)

		// D18: at least one membership (spec/snapshot.md §4.1: `memberships` is
		// never empty). The composite
		// `init(core:memberships:)` has a matching precondition, but that guards a
		// library invariant — a decoded archive is wire-reachable, so an empty
		// map throws rather than trapping.
		guard !snapshot.memberships.entries.isEmpty else {
			throw MLS.RFC9420.SnapshotError.unexpectedlyEmpty(field: "memberships")
		}
		// Ascending by leaf index: `memberships[0]` (which the sole-membership
		// accessors and `unprotect`'s own-message check read) MUST be
		// deterministic, and `Dictionary` iteration order is not.
		var memberships: [MLS.RFC9420.Membership] = []
		for leafKey in snapshot.memberships.entries.keys.sorted() {
			memberships.append(
				try restoreMembership(
					leafKey: leafKey,
					archive: snapshot.memberships.entries[leafKey]!,
					tree: tree, currentEpoch: context.epoch, provider))
		}
		return MLS.RFC9420.Group(core: core, memberships: memberships)
	}

	/// Restores a group from a decoded **format 1** archive (the flat,
	/// single-membership legacy shape, decode-only). Maps the flat client fields
	/// (`my_leaf_index`, `tree_secret_keys`) to the group's one membership, with
	/// no pending self-Update (format 1 has no such field).
	private static func restoreFormat1(
		_ snapshot: SnapshotFormat1, _ provider: any MLS.CipherSuiteProvider
	) throws -> MLS.RFC9420.Group {
		// The current epoch names which store holds the sender's live own-send
		// ratchets (spec/snapshot.md §4.7); decode it before mapping the stores.
		let currentEpoch = try MLS.RFC9420.GroupContext(
			mlsEncoded: snapshot.groupContext
		).epoch
		// Cross-check each store's own_next_generation against its own-leaf chains.
		// For the current epoch, lift those chains into the membership's own_send
		// (a member that had sent resumes at its recorded position); for retained
		// epochs, drop them (they cannot be sent in). The core's stores hold remote
		// senders only either way (§4.3).
		var stores: [UInt64: MessageSecretStoreArchive] = [:]
		var ownSend: OwnSendArchive?
		for (epoch, store) in snapshot.messageSecrets.entries {
			let (stripped, reconstructed) = try strippingOwnSend(
				store, myLeafIndex: snapshot.myLeafIndex,
				isCurrentEpoch: epoch == currentEpoch)
			stores[epoch] = stripped
			if epoch == currentEpoch { ownSend = reconstructed }
		}
		let (core, tree, context) = try restoreCore(
			CoreArchive(
				groupContext: snapshot.groupContext,
				ratchetTree: snapshot.ratchetTree,
				interimTranscriptHash: snapshot.interimTranscriptHash,
				epochSecrets: snapshot.epochSecrets,
				resumptionPsks: snapshot.resumptionPsks,
				messageSecrets: MLS.RFC9420.IntegerKeyedMap(stores),
				retention: snapshot.retention,
				config: snapshot.config, exporterTree: snapshot.exporterTree),
			provider)
		let membership = try restoreMembership(
			leafKey: UInt64(snapshot.myLeafIndex),
			archive: MembershipArchive(
				treeSecretKeys: snapshot.treeSecretKeys, pendingUpdate: nil,
				ownSend: ownSend),
			tree: tree, currentEpoch: context.epoch, provider)
		return MLS.RFC9420.Group(core: core, memberships: [membership])
	}

	/// spec/snapshot.md §4.7: cross-check a format-1 store's `own_next_generation`
	/// against its own-leaf chains (each MUST equal the chain `head_generation`
	/// when present, 0 when absent) and lift the own-leaf chains out of `chains`
	/// (format 2's store is remote-only, §4.3). For the current epoch the own-leaf
	/// chains **are** the sender's live send ratchets, returned as an
	/// `OwnSendArchive` to seed the membership's own_send; a member that had sent
	/// resumes at its recorded position rather than throwing `subtreeExhausted`
	/// against a §9.2-deleted leaf secret. Own chains absent → `nil`, and own send
	/// seeds lazily from the still-present leaf secret. Retained (non-current)
	/// epochs cannot be sent in, so their own chains are dropped, not returned.
	private static func strippingOwnSend(
		_ store: MessageSecretStoreFormat1Archive, myLeafIndex: UInt32,
		isCurrentEpoch: Bool
	) throws -> (store: MessageSecretStoreArchive, ownSend: OwnSendArchive?) {
		var chains = store.chains.entries
		let handshakeKey = (UInt64(myLeafIndex) << 1) | 0
		let applicationKey = (UInt64(myLeafIndex) << 1) | 1
		let handshakeChain = chains.removeValue(forKey: handshakeKey)
		let applicationChain = chains.removeValue(forKey: applicationKey)
		try crossCheckOwnGeneration(
			store.ownNextGeneration.handshake, handshakeChain, kind: "handshake")
		try crossCheckOwnGeneration(
			store.ownNextGeneration.application, applicationChain, kind: "application")

		var ownSend: OwnSendArchive?
		if isCurrentEpoch {
			switch (handshakeChain, applicationChain) {
			case (let handshake?, let application?):
				ownSend = OwnSendArchive(
					handshakeChain: handshake, applicationChain: application)
			case (nil, nil):
				ownSend = nil
			default:
				// A member that has sent seeds both ratchets from one leaf secret,
				// so an honest emitter has both own chains or neither.
				throw MLS.RFC9420.SnapshotError.inconsistentStore(
					"current-epoch own-leaf chains partially present")
			}
		}
		return (
			MessageSecretStoreArchive(
				groupContext: store.groupContext,
				senderDataSecret: store.senderDataSecret,
				signatureKeys: store.signatureKeys,
				secretTree: store.secretTree,
				chains: MLS.RFC9420.IntegerKeyedMap(chains)),
			ownSend
		)
	}

	/// spec/snapshot.md §4.7 cross-check for one kind: `own_next_generation` MUST
	/// equal the own-leaf chain's `head_generation` when the chain is present, and
	/// 0 when it is absent — a mismatch is a decode error.
	private static func crossCheckOwnGeneration(
		_ expected: UInt64, _ chain: ChainArchive?, kind: String
	) throws {
		if let chain {
			guard expected == chain.headGeneration else {
				throw MLS.RFC9420.SnapshotError.inconsistentStore(
					"own_next_generation \(expected) != own-leaf \(kind) chain head "
						+ "\(chain.headGeneration)")
			}
		} else {
			guard expected == 0 else {
				throw MLS.RFC9420.SnapshotError.inconsistentStore(
					"own_next_generation \(expected) nonzero but own-leaf \(kind) "
						+ "chain absent")
			}
		}
	}

	/// The client-agnostic restore shared by both formats: validates the core
	/// section (spec/snapshot.md §4.1.1/§4.3) and builds the `GroupCore`, returning
	/// the ratchet tree and context the per-membership restore needs (to validate
	/// leaves, and to check a pending Update names the current epoch).
	private static func restoreCore(
		_ core: CoreArchive, _ provider: any MLS.CipherSuiteProvider
	) throws -> (
		core: MLS.RFC9420.GroupCore, tree: MLS.RFC9420.RatchetTree,
		context: MLS.RFC9420.GroupContext
	) {
		guard core.config == nil else {
			throw MLS.RFC9420.SnapshotError.unexpectedConfig
		}

		let context = try MLS.RFC9420.GroupContext(mlsEncoded: core.groupContext)
		try context.requireEpoch(below: MLS.GroupContext.restoreEpochLimit)
		guard provider.cipherSuite == context.cipherSuite else {
			throw MLS.RFC9420.SnapshotError.cipherSuiteMismatch
		}
		let nh = provider.hashSize
		let nk = provider.aeadKeySize
		let nn = provider.aeadNonceSize

		try MLS.GroupEngine.requireLength(
			core.interimTranscriptHash.count, expected: nh,
			field: "interim_transcript_hash")
		let epoch = try core.epochSecrets.restoredSecrets(hashSize: nh)

		let nodes = try MLS.RFC9420.decodeRatchetTree(core.ratchetTree)
		try MLS.RFC9420.validateNoTrailingBlank(nodes)
		let tree = try MLS.RFC9420.RatchetTree(nodes)
		try tree.validateNodeKinds()

		// spec/snapshot.md §4.1.1 key 4: resumption_psks within the retention
		// window, never empty, current epoch always retained.
		guard !core.resumptionPsks.entries.isEmpty else {
			throw MLS.RFC9420.SnapshotError.unexpectedlyEmpty(field: "resumption_psks")
		}
		let resumptionFloor = retentionFloor(
			epoch: context.epoch, depth: UInt64(core.retention.resumptionPskDepth))
		var resumptionPsks: [UInt64: SecretBytes] = [:]
		for (epochKey, secret) in core.resumptionPsks.entries {
			try MLS.GroupEngine.requireLength(
				secret.wrappedValue.byteCount, expected: nh, field: "resumption_psk"
			)
			guard epochKey <= context.epoch, epochKey >= resumptionFloor else {
				throw MLS.RFC9420.SnapshotError.inconsistentStore(
					"resumption_psk epoch \(epochKey) outside window "
						+ "[\(resumptionFloor), \(context.epoch)]")
			}
			resumptionPsks[epochKey] = secret.wrappedValue
		}
		guard resumptionPsks[context.epoch] != nil else {
			throw MLS.RFC9420.SnapshotError.inconsistentStore(
				"resumption_psks missing current epoch \(context.epoch)")
		}

		// spec/snapshot.md §4.1.1 key 5: message_secrets ≤ epoch, within depth,
		// never empty, current epoch always present.
		guard !core.messageSecrets.entries.isEmpty else {
			throw MLS.RFC9420.SnapshotError.unexpectedlyEmpty(field: "message_secrets")
		}
		let messageFloor = retentionFloor(
			epoch: context.epoch, depth: UInt64(core.retention.messageSecretsDepth))
		var messageSecrets: [UInt64: MessageSecrets] = [:]
		for (epochKey, storeArchive) in core.messageSecrets.entries {
			guard epochKey <= context.epoch, epochKey >= messageFloor else {
				throw MLS.RFC9420.SnapshotError.inconsistentStore(
					"message_secrets epoch \(epochKey) outside window "
						+ "[\(messageFloor), \(context.epoch)]")
			}
			messageSecrets[epochKey] = try storeArchive.restoredStore(
				epoch: epochKey, topLevel: context,
				topLevelContextBytes: core.groupContext, hashSize: nh,
				aeadKeySize: nk, aeadNonceSize: nn)
		}
		guard messageSecrets[context.epoch] != nil else {
			throw MLS.RFC9420.SnapshotError.inconsistentStore(
				"message_secrets missing current epoch \(context.epoch)")
		}

		let retention = core.retention.policy

		var groupCore = MLS.RFC9420.GroupCore(
			context: context, tree: tree,
			interimTranscriptHash: core.interimTranscriptHash,
			epoch: epoch, retention: retention,
			resumptionPsks: resumptionPsks, messageSecrets: messageSecrets)

		// spec/snapshot.md §4.6: rebuild the current epoch's Exporter Tree from its
		// persisted frontier (never a root), so consumed-component deletions
		// survive the round-trip — FS holds across restore, unlike a root rebuild.
		// Absent only in a migration source that predates the exporter tree; then
		// the group has none and `safeExportSecret` throws until it advances an
		// epoch and installs one (FS-safe — nothing is re-derivable meanwhile).
		if let exporterTreeArchive = core.exporterTree {
			groupCore.exporterTrees = [
				context.epoch: try exporterTreeArchive.restoredExporterTree(
					hashSize: nh)
			]
		}
		return (groupCore, tree, context)
	}

	/// Restores one membership from its archive (spec/snapshot.md §4.1.2: its
	/// leaf-index map key and tree_secret_keys, plus the per-membership pending
	/// self-Update): validates the leaf is a non-blank member, restores its
	/// direct-path secret keys, and rebuilds any
	/// pending self-Update. `leafKey` is the map key (format 2) or `my_leaf_index`
	/// (format 1).
	private static func restoreMembership(
		leafKey: UInt64, archive: MembershipArchive, tree: MLS.RFC9420.RatchetTree,
		currentEpoch: UInt64, _ provider: any MLS.CipherSuiteProvider
	) throws -> MLS.RFC9420.Membership {
		// A leaf index ≥ leaf_count (or ≥ 2^32) names no leaf. Guard BEFORE
		// `leaf(at:)`, whose `2 * index` is a trapping UInt32 multiply
		// (spec/snapshot.md §3/§8: decode never traps).
		guard leafKey < UInt64(tree.leafCount.value) else {
			throw MLS.RFC9420.SnapshotError.myLeafIndexBlank(UInt32(clamping: leafKey))
		}
		let leafIndex = MLS.LeafIndex(value: UInt32(leafKey))
		guard tree.leaf(at: leafIndex) != nil else {
			throw MLS.RFC9420.SnapshotError.myLeafIndexBlank(leafIndex.value)
		}
		// spec/snapshot.md §4.1.2 annotates both secret fields (Nsk); when the
		// provider reports Nsk, restore length-checks against it (§3.1).
		let nsk = provider.hpkeSecretKeySize
		let secretKeys = try restoreTreeSecretKeys(
			archive.treeSecretKeys, myLeafIndex: leafIndex, tree: tree, nsk: nsk)
		let pendingUpdate = try archive.pendingUpdate.map {
			try PendingUpdateEntryArchive.restoredUpdate(
				from: $0, leafIndex: leafIndex, currentEpoch: currentEpoch,
				secretKeySize: nsk)
		}
		let ownSend = try OwnSendArchive.restoredState(
			from: archive.ownSend, currentEpoch: currentEpoch,
			hashSize: provider.hashSize,
			aeadKeySize: provider.aeadKeySize, aeadNonceSize: provider.aeadNonceSize)
		return MLS.RFC9420.Membership(
			leafIndex: leafIndex, secretKeys: secretKeys, pendingUpdate: pendingUpdate,
			ownSend: ownSend)
	}

	/// spec/snapshot.md §4.1.2 key 0: node indices lie on the member's own direct
	/// path (own leaf included), never empty. When `nsk` is given (the provider
	/// reports `Nsk`), each secret is length-checked against it
	/// (spec/snapshot.md §3.1: a wrong-length value is a decode error; §4.1.2
	/// annotates the field `(Nsk)`).
	private static func restoreTreeSecretKeys(
		_ map: MLS.RFC9420.IntegerKeyedMap<SecretField<SecretBytes>>,
		myLeafIndex: MLS.LeafIndex, tree: MLS.RFC9420.RatchetTree, nsk: Int?
	) throws -> [UInt32: MLS.HpkeSecretKey] {
		guard !map.entries.isEmpty else {
			throw MLS.RFC9420.SnapshotError.unexpectedlyEmpty(field: "tree_secret_keys")
		}
		let ownLeafNode = 2 * myLeafIndex.value
		var onDirectPath: Set<UInt32> = [ownLeafNode]
		for step in MLS.TreeMath.directPath(from: ownLeafNode, leafCount: tree.leafCount) {
			onDirectPath.insert(step.path)
		}
		var secretKeys: [UInt32: MLS.HpkeSecretKey] = [:]
		for (nodeKey, secret) in map.entries {
			guard let node = UInt32(exactly: nodeKey), onDirectPath.contains(node)
			else {
				throw MLS.RFC9420.SnapshotError.treeSecretKeyOffDirectPath(
					node: UInt32(clamping: nodeKey))
			}
			// §4.1.2 key 0: keys MUST reference non-blank nodes.
			let occupied =
				MLS.TreeMath.isLeaf(node)
				? tree.leaf(at: MLS.LeafIndex(value: node / 2)) != nil
				: tree.parent(at: node) != nil
			guard occupied else {
				throw MLS.RFC9420.SnapshotError.treeSecretKeyOffDirectPath(
					node: node)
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
