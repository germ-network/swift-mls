import Foundation
import MLSCodec
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary

extension MLS.Slim {
	/// The `slim_mls` GroupContext extension (-01 §12). -01 gives it no
	/// body; this package reads that as an empty `extension_data`. This
	/// package's reading, not the draft's.
	public static let slimMLSExtension = MLS.Extension(
		type: Draft01.ExtensionType.slimMLS, data: Data())

	/// -01 §14:
	/// ```
	/// struct {
	///   HPKEPublicKeyRef external_pub_ref;
	/// } SlimExternalPub;
	/// ```
	/// The body of a `slim_external_pub` GroupInfo extension.
	public struct ExternalPub: Hashable, Sendable {
		public var externalPubRef: HPKEPublicKeyRef

		public init(externalPubRef: HPKEPublicKeyRef) {
			self.externalPubRef = externalPubRef
		}
	}

	package enum NodeType: UInt8, MLSClosedEnum {
		case leaf = 1
		case parent = 2
	}

	/// -01 §13's `SlimNode`. Package-only, like RFC 9420's `Node`: the
	/// ratchet tree travels as extension bytes, and no tree type is public.
	package enum Node: Sendable, Equatable {
		case leaf(LeafNode)
		case parent(MLS.TreeKEM.ParentNode<HPKEPublicKeyRef>)
	}

	/// `optional<SlimNode> slim_ratchet_tree<V>` (-01 §13). Rejects
	/// trailing bytes; the trailing-blank and other tree rules belong to
	/// whoever builds a tree from the nodes.
	package static func decodeRatchetTree(_ bytes: Data) throws -> [Node?] {
		var reader = MLS.Reader(bytes)
		let nodes: [Node?] = try reader.decodeVector(
			maxCount: Int(MLS.LeafIndex.ceiling) - 1)
		try reader.finish()
		return nodes
	}

	package static func encodeRatchetTree(_ nodes: [Node?]) throws -> Data {
		var writer = MLS.Writer()
		try writer.encodeVector(nodes)
		return writer.data
	}
}

extension MLS.Slim.ExternalPub: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encode(externalPubRef)
	}

	public init(from reader: inout MLS.Reader) throws {
		externalPubRef = try reader.decode()
	}
}

extension MLS.Slim.Node: MLSCodable {
	package func encode(to writer: inout MLS.Writer) throws {
		switch self {
		case .leaf(let leafNode):
			try writer.encode(MLS.Slim.NodeType.leaf)
			try writer.encode(leafNode)
		case .parent(let parentNode):
			try writer.encode(MLS.Slim.NodeType.parent)
			try writer.encode(parentNode)
		}
	}

	package init(from reader: inout MLS.Reader) throws {
		switch try MLS.Slim.NodeType(from: &reader) {
		case .leaf: self = .leaf(try reader.decode())
		case .parent: self = .parent(try reader.decode())
		}
	}
}
