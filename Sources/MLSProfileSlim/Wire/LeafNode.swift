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

	/// Why a Slim leaf node or its TBS cannot be built (-01 §5.1).
	public enum LeafNodeError: Error, Sendable, Equatable {
		/// A Merkle proof given for a leaf whose source is not
		/// `key_package`, or none given for one whose source is: -01 §5.1's
		/// `proof` is present exactly when `leaf_node_source = key_package`.
		case proofDoesNotMatchSource
		/// A leaf whose source is `update` or `commit` placed in a
		/// KeyPackage, which belongs to no group.
		case sourceNotKeyPackage
	}

	/// -01 §5.1 `SlimLeafNodeTBS`: the unsigned part of a ``LeafNode``, plus
	/// `group_id` and `leaf_index` for `update` and `commit` leaves. It is
	/// what an `update` or `commit` leaf signs, and the KeyPackage-batch
	/// Merkle leaf for a `key_package` leaf (-01 §7.1). Built first by a
	/// sender, which then signs it or puts it in a batch. Encode-only: it is
	/// never sent.
	public struct LeafNodeTBS: Equatable, Sendable, MLSEncodable {
		public let encryptionKeyRef: HPKEPublicKeyRef
		public let signatureKeyRef: SignaturePublicKeyRef
		public let credentialRef: CredentialRef
		public let capabilities: MLS.Capabilities
		public let source: MLS.LeafNodeSource
		public let extensions: [MLS.Extension]
		public let placement: LeafNode.Placement

		/// Creates the TBS for a leaf with these fields found at `placement`.
		///
		/// Throws ``LeafNodeError/sourceNotKeyPackage`` for an
		/// `update` or `commit` source placed in a KeyPackage. A
		/// `key_package` leaf placed in a group is valid (a member added but
		/// never updated) and carries no group binding, so its placement is
		/// stored as `.keyPackage`: a TBS is equal exactly when its bytes are.
		public init(
			encryptionKeyRef: HPKEPublicKeyRef, signatureKeyRef: SignaturePublicKeyRef,
			credentialRef: CredentialRef, capabilities: MLS.Capabilities,
			source: MLS.LeafNodeSource, extensions: [MLS.Extension],
			placement: LeafNode.Placement
		) throws {
			switch (source, placement) {
			case (.keyPackage, _):
				self.placement = .keyPackage
			case (.update, .keyPackage), (.commit, .keyPackage):
				throw LeafNodeError.sourceNotKeyPackage
			case (.update, .inGroup), (.commit, .inGroup):
				self.placement = placement
			}
			self.encryptionKeyRef = encryptionKeyRef
			self.signatureKeyRef = signatureKeyRef
			self.credentialRef = credentialRef
			self.capabilities = capabilities
			self.source = source
			self.extensions = extensions
		}

		public func encode(to writer: inout MLS.Writer) throws {
			try writer.encodeLeafNodeFields(
				encryptionKeyRef, signatureKeyRef, credentialRef, capabilities,
				source,
				extensions)
			if case .inGroup(let groupID, let leafIndex) = placement {
				try writer.writeOpaque(groupID)
				try writer.encode(leafIndex)
			}
		}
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
		public let signatureRef: SignatureRef
		/// Present exactly when `source` is `key_package`.
		public let proof: KeyPackageMerkleProof?

		/// Creates the leaf `tbs` describes, with its signature reference
		/// and, for a `key_package` leaf, its batch inclusion proof. Throws
		/// ``LeafNodeError/proofDoesNotMatchSource`` unless `proof` is
		/// present exactly when the source is `key_package`.
		public init(
			tbs: LeafNodeTBS, signatureRef: SignatureRef, proof: KeyPackageMerkleProof?
		) throws {
			var isKeyPackage = false
			if case .keyPackage = tbs.source { isKeyPackage = true }
			guard (proof != nil) == isKeyPackage else {
				throw LeafNodeError.proofDoesNotMatchSource
			}
			encryptionKeyRef = tbs.encryptionKeyRef
			signatureKeyRef = tbs.signatureKeyRef
			credentialRef = tbs.credentialRef
			capabilities = tbs.capabilities
			source = tbs.source
			extensions = tbs.extensions
			self.signatureRef = signatureRef
			self.proof = proof
		}

		/// Where a leaf was found, which decides -01 §5.1's second
		/// `select (SlimLeafNodeTBS.leaf_node_source)` arm.
		public enum Placement: Sendable, Equatable {
			/// At `leafIndex` in the ratchet tree of group `groupID`.
			case inGroup(groupID: Data, leafIndex: MLS.LeafIndex)
			/// In a SlimKeyPackage, which belongs to no group yet.
			case keyPackage
		}

		/// This leaf's ``LeafNodeTBS`` at `placement`. Throws
		/// ``LeafNodeError/sourceNotKeyPackage`` for an `update` or
		/// `commit` leaf at `.keyPackage`.
		public func toBeSigned(placement: Placement) throws -> LeafNodeTBS {
			try LeafNodeTBS(
				encryptionKeyRef: encryptionKeyRef,
				signatureKeyRef: signatureKeyRef,
				credentialRef: credentialRef, capabilities: capabilities,
				source: source,
				extensions: extensions, placement: placement)
		}
	}
}

extension MLS.Writer {
	fileprivate mutating func encodeLeafNodeFields(
		_ encryptionKeyRef: MLS.Slim.HPKEPublicKeyRef,
		_ signatureKeyRef: MLS.Slim.SignaturePublicKeyRef,
		_ credentialRef: MLS.Slim.CredentialRef, _ capabilities: MLS.Capabilities,
		_ source: MLS.LeafNodeSource, _ extensions: [MLS.Extension]
	) throws {
		try encode(encryptionKeyRef)
		try encode(signatureKeyRef)
		try encode(credentialRef)
		try encode(capabilities)
		try encode(source)
		try encodeExtensionList(extensions)
	}
}

/// One `SlimKeyPackageMerkleProofNode`: a single `opaque sibling_hash<V>`.
private struct ProofNode: MLSCodable {
	var siblingHash: Data

	func encode(to writer: inout MLS.Writer) throws {
		try writer.writeOpaque(siblingHash)
	}

	init(_ siblingHash: Data) { self.siblingHash = siblingHash }

	init(from reader: inout MLS.Reader) throws {
		siblingHash = Data(try reader.readOpaque())
	}
}

extension MLS.Slim.KeyPackageMerkleProof: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		writer.writeUInt32(leafIndex)
		writer.writeUInt32(treeSize)
		try writer.encodeVector(path.map(ProofNode.init))
	}

	public init(from reader: inout MLS.Reader) throws {
		leafIndex = try reader.readUInt32()
		treeSize = try reader.readUInt32()
		path = try reader.decodeVector(ProofNode.self).map(\.siblingHash)
	}
}

extension MLS.Slim.LeafNode: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encodeLeafNodeFields(
			encryptionKeyRef, signatureKeyRef, credentialRef, capabilities, source,
			extensions)
		try writer.encode(signatureRef)
		if let proof { try writer.encode(proof) }
	}

	public init(from reader: inout MLS.Reader) throws {
		encryptionKeyRef = try reader.decode()
		signatureKeyRef = try reader.decode()
		credentialRef = try reader.decode()
		capabilities = try reader.decode()
		source = try reader.decode()
		extensions = try reader.decodeExtensionList()
		signatureRef = try reader.decode()
		if case .keyPackage = source {
			proof = try reader.decode(MLS.Slim.KeyPackageMerkleProof.self)
		} else {
			proof = nil
		}
	}
}
