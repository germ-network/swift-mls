import Foundation
import MLSCodec
import MLSCrypto
import MLSTreeMath
import MLSVocabulary

extension MLS.Slim {
	/// -01 §5.1 `SlimKeyPackageMerkleProof`. `path` is the
	/// `SlimKeyPackageMerkleProofNode path<V>` vector; each node is a single
	/// `opaque sibling_hash<V>`, so it is held as that hash.
	public struct KeyPackageMerkleProof: Hashable, Sendable {
		public var leafIndex: UInt32
		public var treeSize: UInt32
		public var path: [Data]

		public init(leafIndex: UInt32, treeSize: UInt32, path: [Data]) {
			self.leafIndex = leafIndex
			self.treeSize = treeSize
			self.path = path
		}
	}

	/// Thrown when a `LeafNode` would carry a Merkle proof that disagrees
	/// with its source: -01 §5.1's `proof` is present exactly when
	/// `leaf_node_source = key_package`.
	public enum LeafNodeError: Error, Sendable, Equatable {
		case proofRequiresKeyPackageSource
		case keyPackageSourceRequiresProof
		/// A leaf whose source is `update` or `commit` placed in a
		/// KeyPackage, which belongs to no group.
		case leafNodeSourceNotKeyPackage
	}

	/// -01 §5.1 `SlimLeafNode`: RFC 9420's `LeafNode` with the encryption
	/// key, signature key and credential replaced by references, the
	/// signature by a `SignatureRef` (to the batch signature for a
	/// `key_package` leaf), and a Merkle inclusion proof for `key_package`
	/// leaves.
	public struct LeafNode: Equatable, Sendable {
		public let encryptionKeyRef: HPKEPublicKeyRef
		public let signatureKeyRef: SignaturePublicKeyRef
		public let credentialRef: CredentialRef
		public let capabilities: MLS.Capabilities
		public let source: MLS.LeafNodeSource
		public let extensions: [MLS.Extension]
		public let signature: SignatureRef
		/// Present exactly when `source` is `key_package`.
		public let proof: KeyPackageMerkleProof?

		/// Throws ``LeafNodeError`` unless `proof` is present exactly when
		/// `source` is `key_package`.
		public init(
			encryptionKeyRef: HPKEPublicKeyRef, signatureKeyRef: SignaturePublicKeyRef,
			credentialRef: CredentialRef, capabilities: MLS.Capabilities,
			source: MLS.LeafNodeSource, extensions: [MLS.Extension],
			signature: SignatureRef, proof: KeyPackageMerkleProof?
		) throws {
			fatalError("unimplemented")
		}

		/// Where a leaf was found, which decides -01 §5.1's second
		/// `select (SlimLeafNodeTBS.leaf_node_source)` arm.
		public enum Placement: Sendable, Equatable {
			/// At `leafIndex` in the ratchet tree of group `groupID`.
			case inGroup(groupID: Data, leafIndex: MLS.LeafIndex)
			/// In a SlimKeyPackage, which belongs to no group yet.
			case keyPackage
		}

		/// This leaf's -01 §5.1 `SlimLeafNodeTBS` at `placement`.
		public func toBeSigned(placement: Placement) throws -> LeafNodeTBS {
			fatalError("unimplemented")
		}
	}

	/// -01 §5.1 `SlimLeafNodeTBS`: a ``LeafNode`` without its signature and
	/// proof, plus `group_id` and `leaf_index` for `update` and `commit`
	/// leaves. Signed directly for those leaves; for `key_package` leaves it
	/// is the KeyPackage-batch Merkle leaf (-01 §7.1). Encode-only: it is
	/// never sent.
	public struct LeafNodeTBS: Equatable, Sendable, MLSEncodable {
		public let leafNode: LeafNode
		public let placement: LeafNode.Placement

		public func encode(to writer: inout MLS.Writer) throws {
			fatalError("unimplemented")
		}
	}
}

extension MLS.Slim.KeyPackageMerkleProof: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		fatalError("unimplemented")
	}

	public init(from reader: inout MLS.Reader) throws {
		fatalError("unimplemented")
	}
}

extension MLS.Slim.LeafNode: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		fatalError("unimplemented")
	}

	public init(from reader: inout MLS.Reader) throws {
		fatalError("unimplemented")
	}
}
