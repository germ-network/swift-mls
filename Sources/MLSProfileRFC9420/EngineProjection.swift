import Foundation
import MLSCodec
import MLSCrypto
import MLSGroupEngine
import MLSTreeKEM
import MLSVocabulary

extension MLS.RFC9420 {
	/// RFC 9420's view for the shared group engine. Every non-default
	/// proposal type is `.custom`: this profile applies no custom body to the
	/// tree.
	package enum EngineProjection: MLS.GroupEngine.GroupProjection {
		package typealias Proposal = MLS.RFC9420.Proposal
		package typealias Leaf = MLS.RFC9420.LeafNode
		package typealias KeyPackage = MLS.RFC9420.KeyPackage
		package typealias Slot = MLS.HpkePublicKey

		package static func kind(of proposal: Proposal)
			-> MLS.GroupEngine.ProposalKind<Leaf, KeyPackage>
		{
			switch proposal {
			case .add(let keyPackage): .add(keyPackage, leaf: keyPackage.leafNode)
			case .update(let leaf): .update(leaf)
			case .remove(let removed): .remove(removed)
			case .preSharedKey(let id): .preSharedKey(id)
			case .groupContextExtensions(let extensions):
				.groupContextExtensions(extensions)
			case .appDataUpdate(let update): .appDataUpdate(update)
			case .reInit: .reInit
			case .externalInit: .externalInit
			case .custom(_, let body): .custom(body: body)
			}
		}

		package static func proposalType(of proposal: Proposal) -> MLS.ProposalType {
			proposal.type
		}

		package static func storage(for leaf: Leaf) throws -> (
			record: MLS.RFC9420.LeafRecord, view: MLS.GroupEngine.LeafView<Slot>
		) {
			let r = try leaf.record
			return (r, try view(decoding: r))
		}

		package static func view(of leaf: Leaf) -> MLS.GroupEngine.LeafView<Slot> {
			leaf.engineView
		}

		package static func view(decoding record: MLS.RFC9420.LeafRecord) throws
			-> MLS.GroupEngine.LeafView<Slot>
		{
			try Leaf(mlsEncoded: record.encoded).engineView
		}

		package static func memberViews(
			of tree: MLS.RFC9420.RatchetTree
		) throws -> [MLS.LeafIndex: MLS.GroupEngine.LeafView<Slot>] {
			var members: [MLS.LeafIndex: MLS.GroupEngine.LeafView<Slot>] = [:]
			for (leafIndex, record) in tree.nonBlankLeaves() {
				members[leafIndex] = try view(decoding: record)
			}
			return members
		}

		package static func verifyLeaf(
			_ leaf: Leaf, groupID: Data, leafIndex: MLS.LeafIndex,
			provider: any MLS.CipherSuiteProvider
		) throws {
			try leaf.verifySignature(
				provider,
				placement: .inGroup(groupID: groupID, leafIndex: leafIndex))
		}

		package static func encryptionKey(of leaf: Leaf) -> MLS.HpkePublicKey? {
			leaf.encryptionKey
		}

		package static func validateKeyPackage(
			_ keyPackage: KeyPackage, groupContext: MLS.GroupContext,
			roster: MLS.GroupEngine.LeafPolicyRoster, currentTime: UInt64?,
			provider: any MLS.CipherSuiteProvider
		) throws {
			try keyPackage.validate(
				provider, groupContext: groupContext,
				groupRequirements: roster.groupRequirements,
				memberCredentialTypes: roster.memberCredentialTypes,
				memberCapabilities: roster.memberCapabilities,
				currentTime: currentTime)
		}
	}
}
