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
	enum EngineProjection: MLS.GroupEngine.GroupProjection {
		typealias Proposal = MLS.RFC9420.Proposal
		typealias Leaf = MLS.RFC9420.LeafNode
		typealias KeyPackage = MLS.RFC9420.KeyPackage
		typealias Slot = MLS.HpkePublicKey

		static func kind(of proposal: Proposal)
			-> MLS.GroupEngine.ProposalKind<Leaf, KeyPackage>
		{
			switch proposal {
			case .add(let keyPackage): .add(keyPackage, leaf: keyPackage.leafNode)
			case .update(let leaf): .update(leaf)
			case .remove(let removed): .remove(removed)
			case .preSharedKey(let id): .preSharedKey(id)
			case .groupContextExtensions: .groupContextExtensions
			case .appDataUpdate(let update): .appDataUpdate(update)
			case .reInit: .reInit
			case .externalInit: .externalInit
			case .custom: .custom
			}
		}

		static func proposalType(of proposal: Proposal) -> MLS.ProposalType {
			proposal.type
		}

		static func record(for leaf: Leaf) throws -> MLS.RFC9420.LeafRecord {
			try leaf.record
		}

		static func view(of leaf: Leaf) -> MLS.GroupEngine.LeafView<Slot> {
			leaf.engineView
		}

		static func view(decoding record: MLS.RFC9420.LeafRecord) throws
			-> MLS.GroupEngine.LeafView<Slot>
		{
			try Leaf(mlsEncoded: record.encoded).engineView
		}

		static func verifyLeaf(
			_ leaf: Leaf, groupID: Data, leafIndex: MLS.LeafIndex,
			provider: any MLS.CipherSuiteProvider
		) throws {
			try leaf.verifySignature(
				provider,
				placement: .inGroup(groupID: groupID, leafIndex: leafIndex))
		}

		static func validateKeyPackage(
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
