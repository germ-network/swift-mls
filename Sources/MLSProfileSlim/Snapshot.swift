import Foundation
import MLSCodec
import MLSCrypto
import MLSGroupEngine
import MLSTreeKEM
import MLSVocabulary
import SecretBytes

extension MLS.Slim.Group {
	/// The persisted state of one `MLS.Slim` group (spec/snapshot-slim.md):
	/// the engine's core and membership sections, plus the objects the tree
	/// references, from which restore rebuilds the member roster and the
	/// HPKE-key and signature stores. Draft: no stability across draft
	/// revisions.
	package struct Snapshot: Codable, Sendable, Equatable {
		var format: UInt64
		var core: MLS.GroupEngine.CoreArchive
		var leafIndex: UInt32
		var membership: MLS.GroupEngine.MembershipArchive
		/// A TLS-encoded ``LargeObjectCarrier`` holding exactly the objects
		/// the tree references that this member holds, each list deduplicated
		/// and sorted by encoding.
		var objects: Data

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case format = 0
			case core = 1
			case leafIndex = 2
			case membership = 3
			case objects = 4
		}
	}

	/// The only Slim snapshot format. Disjoint from RFC 9420 snapshot formats,
	/// so either profile rejects the other's archive as an unsupported format.
	package static let snapshotFormat: UInt64 = 0x1_0001

	package func makeSnapshot() throws -> Snapshot {
		fatalError("unimplemented")
	}

	/// This group's state, encoded into zeroizing storage for the caller to
	/// seal. A message held as ``UnresolvedMessage`` and a ``PendingCommit``
	/// are not part of it: a restart before their retry or apply loses them.
	public func archive() throws -> SecretArchive {
		fatalError("unimplemented")
	}

	/// Restores a group from ``archive()``'s output, with standard leaf
	/// authentication and opaque custom proposals, as
	/// ``create(_:groupID:keyPackage:carrier:leafSecretKey:extensions:epochSecret:lifetimeCheck:)``
	/// has. `provider` must back the archived group's cipher suite; it serves
	/// only length checks, the suite match and reference hashes. Throws
	/// ``MLS/SnapshotError`` for an archive this function cannot restore, or a
	/// propagated codec or tree error.
	public static func restore(
		from archive: SecretArchive, _ provider: any MLS.CipherSuiteProvider
	) throws -> MLS.Slim.Group {
		try restore(
			from: archive, provider, leafAuthentication: .standard,
			classifier: .opaque, postCommitCheck: nil)
	}

	/// ``restore(from:_:)`` with the caller's policies, which are never
	/// archived.
	package static func restore(
		from archive: SecretArchive, _ provider: any MLS.CipherSuiteProvider,
		leafAuthentication: MLS.Slim.LeafAuthentication,
		classifier: MLS.Slim.CustomProposalClassifier,
		postCommitCheck: StateCheck?
	) throws -> MLS.Slim.Group {
		fatalError("unimplemented")
	}
}

extension MLS.Slim.Group {
	/// `nodes` as a tree, with each leaf resolved from `resolver`. Rejects an
	/// empty tree, trailing blank leaves or a node of the wrong kind for its
	/// position. Throws ``UnresolvedReferences``
	/// naming every leaf's missing credential, signature key or signature;
	/// an HPKE key may be missing. Shared by join and restore.
	package static func resolvedTree(
		_ nodes: [MLS.Slim.Node?], from resolver: MLS.Slim.LargeObjectResolver,
		using provider: any MLS.CipherSuiteProvider,
		authentication: MLS.Slim.LeafAuthentication
	) throws -> (
		tree: MLS.TreeKEM.RatchetTree<MLS.Slim.HPKEPublicKeyRef>,
		leaves: [(index: MLS.LeafIndex, leaf: MLS.Slim.ResolvedLeafNode)],
		keys: [MLS.Slim.HPKEPublicKeyRef: MLS.HpkePublicKey],
		signatures: [MLS.Slim.SignatureRef: MLS.Slim.Signature]
	) {
		fatalError("unimplemented")
	}
}

extension MLS.TreeKEM.RatchetTree where Slot == MLS.Slim.HPKEPublicKeyRef {
	/// This tree as `slim_ratchet_tree` nodes (-01 §13), decoding each stored
	/// leaf record.
	package var nodes: [MLS.Slim.Node?] {
		get throws { fatalError("unimplemented") }
	}
}
