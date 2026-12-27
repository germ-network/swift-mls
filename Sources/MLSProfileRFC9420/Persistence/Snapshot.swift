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
	typealias CoreArchive = MLS.GroupEngine.CoreArchive
	typealias MembershipArchive = MLS.GroupEngine.MembershipArchive
	typealias FormatProbe = MLS.GroupEngine.FormatProbe
	typealias SnapshotConfig = MLS.GroupEngine.SnapshotConfig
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
		let coreArchive = try CoreArchive(core.state, ratchetTree: treeWriter.data)

		// One entry per local membership, keyed by leaf index (membership
		// identity). `uniqueKeysWithValues` would trap on a duplicate leaf, which
		// the composite invariant forbids (a live `Group` never holds two
		// memberships on one leaf).
		let membershipsMap = MLS.RFC9420.IntegerKeyedMap(
			Dictionary(
				uniqueKeysWithValues: memberships.map {
					(
						UInt64($0.leafIndex.value),
						MembershipArchive($0, currentEpoch: context.epoch)
					)
				}))

		return Snapshot(format: 2, core: coreArchive, memberships: membershipsMap)
	}

	/// The standalone artifact convenience of D10: the `Snapshot` encoded into a
	/// `SecretArchive` held entirely in zeroizing storage. The consumer seals it
	/// (`SecretArchive.seal`) at its own boundary.
	public func archive() throws -> SecretArchive {
		try SecretArchive(encoding: makeSnapshot())
	}
}
