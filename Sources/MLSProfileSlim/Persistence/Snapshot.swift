import Foundation
import MLSCodec
import MLSCrypto
import MLSGroupEngine
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes

extension MLS.Slim.Group {
	/// The persisted state of one `MLS.Slim` group (spec/snapshot-slim.md):
	/// the engine's core and local client sections, plus the objects the tree
	/// references, from which restore rebuilds the member roster and the
	/// HPKE-key and signature stores. Draft: no stability across draft
	/// revisions.
	package struct Snapshot: Codable, Sendable, Equatable {
		var format: UInt64
		var core: MLS.GroupEngine.CoreArchive
		var leafIndex: UInt32
		var localClient: MLS.GroupEngine.LocalClientArchive
		/// A TLS-encoded ``LargeObjectCarrier`` holding exactly the objects
		/// the tree references that this member holds, each list deduplicated
		/// and sorted by encoding.
		var objects: Data

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case format = 0
			case core = 1
			case leafIndex = 2
			case localClient = 3
			case objects = 4
		}
	}

	/// The only Slim snapshot format. Disjoint from RFC 9420 snapshot formats,
	/// so either profile rejects the other's archive as an unsupported format.
	package static let snapshotFormat: UInt64 = 0x1_0001

	package func makeSnapshot() throws -> Snapshot {
		Snapshot(
			format: Self.snapshotFormat,
			core: try MLS.GroupEngine.CoreArchive(
				core, ratchetTree: try MLS.Slim.encodeRatchetTree(core.tree.nodes)),
			leafIndex: myLeafIndex.value,
			localClient: MLS.GroupEngine.LocalClientArchive(
				localClient, currentEpoch: core.context.epoch),
			objects: try canonicalTreeObjects().mlsEncoded())
	}

	/// ``treeObjects()`` in the one order and multiplicity an archive holds:
	/// each list deduplicated and sorted bytewise by each object's TLS
	/// encoding, with no HPKE ciphertexts. Equal state gives equal bytes.
	func canonicalTreeObjects() throws -> MLS.Slim.LargeObjectCarrier {
		let objects = treeObjects()
		return MLS.Slim.LargeObjectCarrier(
			hpkePublicKeys: try Self.canonical(objects.hpkePublicKeys),
			signaturePublicKeys: try Self.canonical(objects.signaturePublicKeys),
			credentials: try Self.canonical(objects.credentials),
			signatures: try Self.canonical(objects.signatures))
	}

	private static func canonical<Object: MLSCodable>(_ objects: [Object]) throws
		-> [Object]
	{
		var byEncoding: [Data: Object] = [:]
		for object in objects { byEncoding[try object.mlsEncoded()] = object }
		return byEncoding.sorted { $0.key.lexicographicallyPrecedes($1.key) }.map(\.value)
	}

	/// This group's state, encoded into zeroizing storage for the caller to
	/// seal. A message held as ``UnresolvedMessage`` and a ``PendingCommit``
	/// are not part of it: a restart before their retry or apply loses them.
	public func archive() throws -> SecretArchive {
		try SecretArchive(encoding: makeSnapshot())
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
		let format = try archive.decode(MLS.GroupEngine.FormatProbe.self).format
		guard format == snapshotFormat else {
			throw MLS.SnapshotError.unsupportedFormat(format)
		}
		let snapshot = try archive.decode(Snapshot.self)
		var keys: [MLS.Slim.HPKEPublicKeyRef: MLS.HpkePublicKey] = [:]
		var signatures: [MLS.Slim.SignatureRef: MLS.Slim.Signature] = [:]
		let core: MLS.GroupEngine.Core<MLS.Slim.EngineProjection>
		do {
			core = try snapshot.core.restoredCore(using: provider) { treeBytes in
				var resolver = MLS.Slim.LargeObjectResolver()
				let carrier: MLS.Slim.LargeObjectCarrier
				do {
					carrier = try MLS.Slim.LargeObjectCarrier(
						mlsEncoded: snapshot.objects)
				} catch {
					throw MLS.SnapshotError.inconsistentStore("objects")
				}
				try resolver.add(carrier, using: provider)
				let resolved = try resolvedTree(
					try MLS.Slim.decodeRatchetTree(treeBytes), from: resolver,
					using: provider, authentication: leafAuthentication)
				keys = resolved.keys
				signatures = resolved.signatures
				return (
					resolved.tree,
					Dictionary(
						uniqueKeysWithValues: resolved.leaves.map {
							($0.index, $0.leaf.view)
						})
				)
			}
		} catch is MLS.Slim.UnresolvedReferences {
			// The archive omits an object the tree references; there is no
			// one to fetch it from.
			throw MLS.SnapshotError.inconsistentStore("objects")
		}
		let localClient = try snapshot.localClient.restoredLocalClient(
			leafKey: UInt64(snapshot.leafIndex), tree: core.tree,
			currentEpoch: core.context.epoch, using: provider)
		let group = MLS.Slim.Group(
			core: core, localClient: localClient, keys: keys,
			leafAuthentication: leafAuthentication, signatures: signatures,
			classifier: classifier, postCommitCheck: postCommitCheck)
		// What the archive holds must be exactly what the tree references and
		// this member holds, in canonical form.
		guard try group.canonicalTreeObjects().mlsEncoded() == snapshot.objects else {
			throw MLS.SnapshotError.inconsistentStore("objects")
		}
		return group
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
		guard let last = nodes.last else { throw MLS.TreeKEM.TreeError.emptyTree }
		guard last != nil else { throw MLS.TreeKEM.TreeError.trailingBlankLeaves }

		var treeNodes: [MLS.TreeKEM.TreeNode<MLS.Slim.HPKEPublicKeyRef>?] = []
		var leaves: [(index: MLS.LeafIndex, leaf: MLS.Slim.ResolvedLeafNode)] = []
		var keys: [MLS.Slim.HPKEPublicKeyRef: MLS.HpkePublicKey] = [:]
		var signatures: [MLS.Slim.SignatureRef: MLS.Slim.Signature] = [:]
		var missing: Set<MLS.Slim.ReferenceID> = []
		for (position, node) in nodes.enumerated() {
			switch node {
			case nil: treeNodes.append(nil)
			case .leaf(let leafNode):
				treeNodes.append(.leaf(try leafNode.record))
				do {
					let leaf = try MLS.Slim.ResolvedLeafNode(
						resolving: leafNode, from: resolver,
						using: provider,
						authentication: authentication)
					leaves.append(
						(MLS.LeafIndex(value: UInt32(position / 2)), leaf))
					signatures[leafNode.signatureRef] = leaf.signature
					if let key = leaf.encryptionKey {
						keys[leafNode.encryptionKeyRef] = key
					}
				} catch let error as MLS.Slim.UnresolvedReferences {
					missing.formUnion(error.missing)
				}
			case .parent(let parent):
				treeNodes.append(.parent(parent))
				switch resolver.resolve(parent.encryptionKey, using: provider) {
				case .resolved(let key): keys[parent.encryptionKey] = key
				case .unresolved: break
				case .invalid(let error): throw error
				}
			}
		}
		let tree = try MLS.TreeKEM.RatchetTree(nodes: treeNodes)
		try tree.validateNodeKinds()
		if !missing.isEmpty { throw MLS.Slim.UnresolvedReferences(missing: missing) }
		return (tree, leaves, keys, signatures)
	}
}

extension MLS.TreeKEM.RatchetTree where Slot == MLS.Slim.HPKEPublicKeyRef {
	/// This tree as `slim_ratchet_tree` nodes (-01 §13), decoding each stored
	/// leaf record.
	package var nodes: [MLS.Slim.Node?] {
		get throws {
			try (0..<serializedNodeCount).map { index in
				if MLS.TreeMath.isLeaf(index) {
					return try leaf(at: MLS.LeafIndex(value: index / 2)).map {
						.leaf(try MLS.Slim.LeafNode(mlsEncoded: $0.encoded))
					}
				}
				return parent(at: index).map { .parent($0) }
			}
		}
	}
}
