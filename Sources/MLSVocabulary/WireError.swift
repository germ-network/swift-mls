import MLSCodec
import MLSFraming

extension MLS {
	public enum WireError: Error, Sendable, Equatable {
		case unknownLeafNodeSource(UInt8)
		case unknownWireFormat(MLS.WireFormat)
		case unknownProposalType(UInt16)
		case unknownProposalOrRefType(UInt8)
		case unknownContentType(MLS.ContentType)
		case unsupportedProtocolVersion(MLS.ProtocolVersion)
		/// A `uint32`-form application PSK carried a `component_id ≥ 2^16`, which
		/// has no Exporter Tree leaf and cannot fit the -09 `uint16 ComponentID`.
		case componentIDOverflowsUInt16(UInt32)
		/// An extension list repeats a type. RFC 9420 §13.4: "Any field containing
		/// a list of extensions MUST NOT have more than one extension of any given
		/// type." Thrown when decoding such a list and when asked to build one.
		case duplicateExtensionType(ExtensionType)
		/// RFC 9420 §10: "The field leaf_node.leaf_node_source of the
		/// LeafNode in a KeyPackage MUST be set to key_package"; §7.3
		/// restates it as a validation step. A leaf found in a KeyPackage
		/// whose source is `update` or `commit` cannot even be signed —
		/// §7.2's `LeafNodeTBS` would bind a `(group_id, leaf_index)` that
		/// does not exist — so this is thrown at TBS assembly rather than
		/// waiting for the signature to fail.
		///
		/// `KeyPackage.validate` runs the full §10.1 suite on every Add;
		/// this error is the TBS-assembly half of the source rule, thrown
		/// before a signature could even be checked.
		case leafNodeSourceNotKeyPackage
		/// `KeyPackage.reference` was called with a provider for a
		/// different cipher suite than the package itself declares.
		case cipherSuiteMismatch
	}
}
