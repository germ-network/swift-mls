import MLSCodec
import MLSCrypto
import MLSGroupEngine
import MLSTreeKEM
import SecretBytes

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
		let (core, tree) = try Self.restoredCore(snapshot.core, provider)
		let context = core.context

		// D18: at least one membership (spec/snapshot.md §4.1: `memberships` is
		// never empty). The composite
		// `init(core:memberships:)` has a matching precondition, but that guards a
		// library invariant — a decoded archive is wire-reachable, so an empty
		// map throws rather than trapping.
		guard !snapshot.memberships.entries.isEmpty else {
			throw MLS.RFC9420.SnapshotError.unexpectedlyEmpty(field: "memberships")
		}
		guard snapshot.memberships.entries.count == 1 else {
			throw MLS.RFC9420.SnapshotError.multipleMemberships(
				count: snapshot.memberships.entries.count)
		}
		// Ascending by leaf index: `memberships[0]` (which the sole-membership
		// accessors read) MUST be
		// deterministic, and `Dictionary` iteration order is not.
		var memberships: [MLS.RFC9420.Membership] = []
		for leafKey in snapshot.memberships.entries.keys.sorted() {
			memberships.append(
				try snapshot.memberships.entries[leafKey]!.restoredMembership(
					leafKey: leafKey, tree: tree, currentEpoch: context.epoch,
					using: provider))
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
		let (core, tree) = try Self.restoredCore(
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
		let membership = try MembershipArchive(
			treeSecretKeys: snapshot.treeSecretKeys, pendingUpdate: nil,
			ownSend: ownSend
		).restoredMembership(
			leafKey: UInt64(snapshot.myLeafIndex), tree: tree,
			currentEpoch: core.context.epoch, using: provider)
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

	/// The client-agnostic restore shared by both formats: the engine's core
	/// section restore, with this profile's tree decode and roster.
	private static func restoredCore(
		_ archive: CoreArchive, _ provider: any MLS.CipherSuiteProvider
	) throws -> (core: MLS.RFC9420.GroupCore, tree: MLS.RFC9420.RatchetTree) {
		let state: MLS.GroupEngine.Core<MLS.RFC9420.EngineProjection> =
			try archive.restoredCore(using: provider) { bytes in
				let nodes = try MLS.RFC9420.decodeRatchetTree(bytes)
				try MLS.RFC9420.validateNoTrailingBlank(nodes)
				let tree = try MLS.RFC9420.RatchetTree(nodes)
				try tree.validateNodeKinds()
				return (
					tree, try MLS.RFC9420.EngineProjection.memberViews(of: tree)
				)
			}
		return (MLS.RFC9420.GroupCore(state: state), state.tree)
	}
}
