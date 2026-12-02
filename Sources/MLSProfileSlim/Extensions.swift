import Foundation
import MLSCodec
import MLSTreeKEM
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
		fatalError("unimplemented")
	}

	package static func encodeRatchetTree(_ nodes: [Node?]) throws -> Data {
		fatalError("unimplemented")
	}
}

extension MLS.Slim.ExternalPub: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		fatalError("unimplemented")
	}

	public init(from reader: inout MLS.Reader) throws {
		fatalError("unimplemented")
	}
}

extension MLS.Slim.Node: MLSCodable {
	package func encode(to writer: inout MLS.Writer) throws {
		fatalError("unimplemented")
	}

	package init(from reader: inout MLS.Reader) throws {
		fatalError("unimplemented")
	}
}
