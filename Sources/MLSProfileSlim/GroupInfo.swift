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
	/// ``Envelope``, which `init(from:)` cannot receive.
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
	/// Throws ``MLS/Slim/WireRuleError`` if `signature`'s variant is not the
	/// one `envelope` requires or `extensions` holds a replaced RFC 9420
	/// extension, so a malformed GroupInfo can't be emitted.
	public func encode(in envelope: MLS.Slim.Envelope, to writer: inout MLS.Writer) throws {
		fatalError("unimplemented")
	}

	/// Decodes and enforces the same rules as ``encode(in:to:)``.
	public static func decode(
		in envelope: MLS.Slim.Envelope, from reader: inout MLS.Reader
	) throws -> Self {
		fatalError("unimplemented")
	}

	/// `SlimGroupInfoTBS`: every field except `signature`, signed under
	/// "GroupInfoTBS" (-01 §5.3).
	public func toBeSigned() throws -> Data {
		fatalError("unimplemented")
	}
}
