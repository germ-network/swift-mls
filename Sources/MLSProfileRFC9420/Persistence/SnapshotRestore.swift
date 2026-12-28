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
		// never empty). A decoded archive is wire-reachable, so an empty
		// map throws rather than trapping.
		guard !snapshot.memberships.entries.isEmpty else {
			throw MLS.RFC9420.SnapshotError.unexpectedlyEmpty(field: "memberships")
		}
		guard snapshot.memberships.entries.count == 1 else {
			throw MLS.RFC9420.SnapshotError.multipleMemberships(
				count: snapshot.memberships.entries.count)
		}
		let (leafKey, archive) = snapshot.memberships.entries.first!
		let membership = try archive.restoredMembership(
			leafKey: leafKey, tree: tree, currentEpoch: context.epoch, using: provider)
		return MLS.RFC9420.Group(core: core, membership: membership)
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
