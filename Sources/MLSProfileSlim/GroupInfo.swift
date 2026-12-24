import Foundation
import MLSCodec
import MLSFraming
import MLSTreeMath
import MLSVocabulary

extension MLS.Slim {
	/// -01 §5.3:
	/// ```
	/// struct {
	///   GroupContext group_context;
	///   Extension extensions<V>;
	///   MAC confirmation_tag;
	///   uint32 signer;
	///   SignatureOrRef signature;
	/// } SlimGroupInfo;
	/// ```
	/// Not `MLSCodable`: the `signature` variant it may carry depends on its
	/// ``Envelope``, which `init(from:)` cannot receive; use
	/// ``encode(in:to:)`` and ``decode(in:from:)``.
	public struct GroupInfo: Sendable, Equatable {
		public var groupContext: MLS.GroupContext
		/// Never RFC 9420's `ratchet_tree` or `external_pub`; -01 §13/§14
		/// replace them with `slim_ratchet_tree` and `slim_external_pub`.
		public var extensions: [MLS.Extension]
		public var confirmationTag: MLS.ConfirmationTag
		public var signer: MLS.LeafIndex
		public var signature: SignatureOrRef

		public init(
			groupContext: MLS.GroupContext, extensions: [MLS.Extension],
			confirmationTag: MLS.ConfirmationTag, signer: MLS.LeafIndex,
			signature: SignatureOrRef
		) {
			self.groupContext = groupContext
			self.extensions = extensions
			self.confirmationTag = confirmationTag
			self.signer = signer
			self.signature = signature
		}
	}
}

extension MLS.Slim.GroupInfo {
	private static let replacedRFC9420Extensions: Set<UInt16> = [
		MLS.KnownExtensionType.ratchetTree.rawValue,
		MLS.KnownExtensionType.externalPub.rawValue,
	]

	private static func validateExtensions(_ extensions: [MLS.Extension]) throws {
		for ext in extensions where replacedRFC9420Extensions.contains(ext.type.rawValue) {
			throw MLS.Slim.WireRuleError.replacedRFC9420Extension(ext.type)
		}
	}

	private func encodeTBS(to writer: inout MLS.Writer) throws {
		try writer.encode(groupContext)
		try writer.encodeExtensionList(extensions)
		try writer.encode(confirmationTag)
		try writer.encode(signer)
	}

	/// Throws ``MLS/Slim/WireRuleError`` if `signature`'s variant is not the
	/// one `envelope` requires or `extensions` holds a replaced RFC 9420
	/// extension, so a malformed GroupInfo can't be emitted.
	public func encode(in envelope: MLS.Slim.Envelope, to writer: inout MLS.Writer) throws {
		try Self.validateExtensions(extensions)
		guard signature.signatureType == envelope.requiredSignatureType else {
			throw MLS.Slim.WireRuleError.wrongSignatureType(
				required: envelope.requiredSignatureType)
		}
		try encodeTBS(to: &writer)
		try writer.encode(signature)
	}

	/// Decodes and enforces the same rules as ``encode(in:to:)``.
	public static func decode(
		in envelope: MLS.Slim.Envelope, from reader: inout MLS.Reader
	) throws -> Self {
		let groupContext = try MLS.GroupContext(from: &reader)
		let extensions = try reader.decodeExtensionList()
		try validateExtensions(extensions)
		let confirmationTag = try MLS.ConfirmationTag(from: &reader)
		let signer = try MLS.LeafIndex(from: &reader)
		let signature = try MLS.Slim.SignatureOrRef(from: &reader)
		guard signature.signatureType == envelope.requiredSignatureType else {
			throw MLS.Slim.WireRuleError.wrongSignatureType(
				required: envelope.requiredSignatureType)
		}
		return Self(
			groupContext: groupContext,
			extensions: extensions,
			confirmationTag: confirmationTag,
			signer: signer,
			signature: signature)
	}

	/// `SlimGroupInfoTBS`: every field except `signature`, signed under
	/// "GroupInfoTBS" (-01 §5.3).
	public func toBeSigned() throws -> Data {
		var writer = MLS.Writer()
		try encodeTBS(to: &writer)
		return writer.data
	}
}
