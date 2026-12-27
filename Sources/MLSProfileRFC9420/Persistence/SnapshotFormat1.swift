import Foundation
import MLSCodec
import MLSGroupEngine
import SecretBytes

extension MLS.RFC9420.Group {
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
}
