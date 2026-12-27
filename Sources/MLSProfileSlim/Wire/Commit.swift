import MLSCodec

extension MLS.Slim {
	/// -01 §9:
	/// ```
	/// struct {
	///   HPKEPublicKeyRef  encryption_key_ref;
	///   HPKECiphertextRef encrypted_path_secret_refs<V>;
	/// } SlimUpdatePathNode;
	/// ```
	public struct UpdatePathNode: Hashable, Sendable {
		public var encryptionKeyRef: HPKEPublicKeyRef
		public var encryptedPathSecretRefs: [HPKECiphertextRef]

		public init(
			encryptionKeyRef: HPKEPublicKeyRef,
			encryptedPathSecretRefs: [HPKECiphertextRef]
		) {
			self.encryptionKeyRef = encryptionKeyRef
			self.encryptedPathSecretRefs = encryptedPathSecretRefs
		}
	}

	/// -01 §9: `struct { SlimLeafNode leaf_node; SlimUpdatePathNode
	/// nodes<V>; } SlimUpdatePath;`
	public struct UpdatePath: Equatable, Sendable {
		public var leafNode: LeafNode
		public var nodes: [UpdatePathNode]

		public init(leafNode: LeafNode, nodes: [UpdatePathNode]) {
			self.leafNode = leafNode
			self.nodes = nodes
		}
	}

	/// -01 §9: `struct { ProposalOrRef proposals<V>; optional<SlimUpdatePath>
	/// path; } SlimCommit;`
	public struct Commit: Equatable, Sendable {
		public var proposals: [ProposalOrRef]
		public var path: UpdatePath?

		public init(proposals: [ProposalOrRef], path: UpdatePath?) {
			self.proposals = proposals
			self.path = path
		}
	}
}

extension MLS.Slim.UpdatePathNode: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encode(encryptionKeyRef)
		try writer.encodeVector(encryptedPathSecretRefs)
	}

	public init(from reader: inout MLS.Reader) throws {
		encryptionKeyRef = try reader.decode()
		encryptedPathSecretRefs = try reader.decodeVector()
	}
}

extension MLS.Slim.UpdatePath: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encode(leafNode)
		try writer.encodeVector(nodes)
	}

	public init(from reader: inout MLS.Reader) throws {
		leafNode = try reader.decode()
		nodes = try reader.decodeVector()
	}
}

extension MLS.Slim.Commit: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encodeVector(proposals)
		try writer.encodeOptional(path)
	}

	public init(from reader: inout MLS.Reader) throws {
		proposals = try reader.decodeVector()
		path = try reader.decodeOptional()
	}
}
