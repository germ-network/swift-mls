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
	typealias LocalClientArchive = MLS.GroupEngine.LocalClientArchive
	typealias FormatProbe = MLS.GroupEngine.FormatProbe
	typealias SnapshotConfig = MLS.GroupEngine.SnapshotConfig
}

extension MLS.RFC9420.Group {
	// MARK: - Schema (spec/snapshot.md §4)

	/// The persisted state of one `MLS.RFC9420` group — the `Snapshot` archive
	/// (spec/snapshot.md §4.1, format 2), a `Codable` value with secrets carried
	/// as `@SecretField`. The API vends this type (design decision D10): a consumer
	/// either composes it into its own archive or seals the standalone
	/// `SecretArchive` from `archive()`. Sealing is out of this format's scope
	/// (spec/snapshot.md §7): the library never holds a key for its own state.
	///
	/// **Format 2**: a client-agnostic `core` plus the client's
	/// `LocalClientArchive`, keyed by its leaf index, with its tree-path secret
	/// keys and pending self-Update. `makeSnapshot` always emits format 2; restore
	/// only accepts format 2.
	public struct Snapshot: Codable, Sendable, Equatable {
		var format: UInt64
		var core: CoreArchive
		/// The client's one entry, keyed by its leaf index. Restore rejects an
		/// empty map and one with more than one entry.
		var memberships: MLS.RFC9420.IntegerKeyedMap<LocalClientArchive>

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case format = 0
			case core = 1
			case memberships = 2
		}
	}
}

// MARK: - Encode

extension MLS.RFC9420.Group {
	/// Builds the format-2 `Snapshot` of this group's current state: a
	/// client-agnostic `core` plus the client's membership entry, keyed by its
	/// leaf index. It persists the local client's pending self-Update.
	public func makeSnapshot() throws -> Snapshot {
		var treeWriter = MLS.Writer()
		try treeWriter.encodeVector(try tree.nodes)
		let coreArchive = try CoreArchive(core.state, ratchetTree: treeWriter.data)

		let membershipsMap = MLS.RFC9420.IntegerKeyedMap([
			UInt64(localClient.leafIndex.value):
				LocalClientArchive(localClient, currentEpoch: context.epoch)
		])

		return Snapshot(format: 2, core: coreArchive, memberships: membershipsMap)
	}

	/// The standalone artifact convenience of D10: the `Snapshot` encoded into a
	/// `SecretArchive` held entirely in zeroizing storage. The consumer seals it
	/// (`SecretArchive.seal`) at its own boundary.
	public func archive() throws -> SecretArchive {
		try SecretArchive(encoding: makeSnapshot())
	}
}
