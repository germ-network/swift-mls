import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSVocabulary

extension MLS.Slim {
	/// -01 §9.4 `OuterUpdateHash`, an `app_data_dictionary` component of a
	/// single-signature commit's path leaf under
	/// ``Draft01/ComponentID/outerUpdateHash``:
	/// ```
	/// struct { opaque outer_update_hash<V>; } OuterUpdateHash;
	/// struct { SlimUpdatePathNode nodes<V>; } OuterSlimUpdatePath;
	/// struct {
	///   ProposalOrRef proposals<V>;
	///   optional<OuterSlimUpdatePath> path;
	/// } OuterSlimCommit;
	/// struct {
	///   opaque group_id<V>; uint64 epoch; Sender sender;
	///   opaque authenticated_data<V>; ContentType content_type;
	///   select (content_type) { case commit: OuterSlimCommit commit; };
	/// } OuterFramedContent;
	/// struct {
	///   ProtocolVersion version = mls10; WireFormat wire_format;
	///   OuterFramedContent content; GroupContext context;
	/// } SlimFramedContentTBH;
	/// ```
	struct OuterUpdateHash: Hashable, Sendable {
		var value: Data

		init(_ value: Data) {
			self.value = value
		}

		/// The suite hash of `Encode(SlimFramedContentTBH)` for the commit
		/// `framed`, a commit with a path, its leaf left out. `groupContext` is
		/// the epoch's GroupContext before the commit: -01 §9.4 does not say
		/// which, and the provisional one would be circular; this package's
		/// reading.
		static func compute(
			for framed: FramedContent, wireFormat: MLS.WireFormat,
			groupContext: MLS.GroupContext, using provider: any MLS.CipherSuiteProvider
		) throws -> OuterUpdateHash {
			try OuterUpdateHash(
				provider.hash(
					toBeHashed(
						for: framed, wireFormat: wireFormat,
						groupContext: groupContext)))
		}

		/// The same hash from the header fields, `proposals` and `nodes`, for a
		/// sender whose path leaf does not exist yet.
		static func compute(
			groupID: Data, epoch: UInt64, sender: MLS.Sender,
			authenticatedData: Data, proposals: [ProposalOrRef],
			nodes: [UpdatePathNode],
			wireFormat: MLS.WireFormat, groupContext: MLS.GroupContext,
			using provider: any MLS.CipherSuiteProvider
		) throws -> OuterUpdateHash {
			try OuterUpdateHash(
				provider.hash(
					toBeHashed(
						groupID: groupID, epoch: epoch, sender: sender,
						authenticatedData: authenticatedData,
						proposals: proposals,
						nodes: nodes, wireFormat: wireFormat,
						groupContext: groupContext)))
		}

		/// `Encode(SlimFramedContentTBH)`. `framed` must be a commit with a
		/// path (a precondition: callers decide §9.4 applies first).
		static func toBeHashed(
			for framed: FramedContent, wireFormat: MLS.WireFormat,
			groupContext: MLS.GroupContext
		) throws -> Data {
			guard case .commit(let commit) = framed.content, let path = commit.path
			else {
				preconditionFailure("OuterUpdateHash covers a commit with a path")
			}
			return try toBeHashed(
				groupID: framed.groupID, epoch: framed.epoch, sender: framed.sender,
				authenticatedData: framed.authenticatedData,
				proposals: commit.proposals, nodes: path.nodes,
				wireFormat: wireFormat,
				groupContext: groupContext)
		}

		/// `Encode(SlimFramedContentTBH)` for a commit with these header
		/// fields, `proposals` and a path of `nodes`.
		static func toBeHashed(
			groupID: Data, epoch: UInt64, sender: MLS.Sender, authenticatedData: Data,
			proposals: [ProposalOrRef], nodes: [UpdatePathNode],
			wireFormat: MLS.WireFormat, groupContext: MLS.GroupContext
		) throws -> Data {
			var writer = MLS.Writer()
			try writer.encode(MLS.ProtocolVersion.mls10)
			try writer.encode(wireFormat)
			try writer.writeOpaque(groupID)
			writer.writeUInt64(epoch)
			try writer.encode(sender)
			try writer.writeOpaque(authenticatedData)
			try writer.encode(MLS.ContentType.commit)
			try writer.encodeVector(proposals)
			writer.writeUInt8(1)
			try writer.encodeVector(nodes)
			try writer.encode(groupContext)
			return writer.data
		}
	}
}

extension MLS.Slim.OuterUpdateHash: MLSCodable {
	func encode(to writer: inout MLS.Writer) throws {
		try writer.writeOpaque(value)
	}

	init(from reader: inout MLS.Reader) throws {
		value = Data(try reader.readOpaque())
	}
}

extension MLS.Slim.LeafNode {
	/// The one ``MLS/Slim/OuterUpdateHash`` component of this leaf's
	/// `app_data_dictionary`; a missing, malformed or duplicated one throws
	/// ``MLS/Slim/WireRuleError/invalidOuterUpdateHash`` (-01 §9.4).
	func outerUpdateHash() throws -> MLS.Slim.OuterUpdateHash {
		guard let ext = extensions.first(where: { $0.type == appDataDictionaryType }),
			let dictionary = try? MLS.Extensions.AppDataDictionary(
				mlsEncoded: ext.data),
			let value = dictionary.components[
				MLS.Slim.Draft01.ComponentID.outerUpdateHash],
			let hash = try? MLS.Slim.OuterUpdateHash(mlsEncoded: value)
		else { throw MLS.Slim.WireRuleError.invalidOuterUpdateHash }
		return hash
	}
}
