import Foundation
import MLSCodec
import MLSCrypto
import MLSGroupEngine
import MLSTreeKEM
import MLSVocabulary

extension MLS.Slim {
	/// MLS.Slim's view for the shared group engine, over resolved forms:
	/// every per-call decision (resolution, leaf authentication, custom
	/// proposal classification) is made before the engine sees a value.
	/// Tree records hold the slim leaf encoding, so tree hashes run over it
	/// (-01 §5).
	package enum EngineProjection: MLS.GroupEngine.GroupProjection {
		package typealias Proposal = ResolvedProposal
		package typealias Leaf = ResolvedLeafNode
		package typealias KeyPackage = ResolvedKeyPackage

		/// The provisional context's tree hash for path encryption: committer leaf
		/// blank, so the path leaf can bind the ciphertexts (-01 §9.4).
		package static let pathEncryptionContext = MLS.GroupEngine.PathEncryptionContext
			.committerLeafBlank
		package typealias Slot = HPKEPublicKeyRef

		package static func kind(of proposal: Proposal)
			-> MLS.GroupEngine.ProposalKind<Leaf, KeyPackage>
		{
			switch proposal {
			case .add(let keyPackage): .add(keyPackage, leaf: keyPackage.leaf)
			case .update(let leaf): .update(leaf)
			case .remove(let removed): .remove(removed)
			case .preSharedKey(let id): .preSharedKey(id)
			case .reInit: .reInit
			case .externalInit: .externalInit
			case .groupContextExtensions(let extensions):
				.groupContextExtensions(extensions)
			case .appDataUpdate(let update): .appDataUpdate(update)
			case .customAdd(_, let keyPackage): .add(keyPackage, leaf: keyPackage.leaf)
			case .customUpdate(_, let leaf): .update(leaf)
			case .custom(_, let body): .custom(body: body)
			}
		}

		package static func proposalType(of proposal: Proposal) -> MLS.ProposalType {
			switch proposal {
			case .add: .init(.add)
			case .update: .init(.update)
			case .remove: .init(.remove)
			case .preSharedKey: .init(.preSharedKey)
			case .reInit: .init(.reInit)
			case .externalInit: .init(.externalInit)
			case .groupContextExtensions: .init(.groupContextExtensions)
			case .appDataUpdate: .init(.appDataUpdate)
			case .customAdd(let type, _), .customUpdate(let type, _),
				.custom(let type, _):
				type
			}
		}

		package static func storage(for leaf: Leaf) throws -> (
			record: MLS.TreeKEM.LeafRecord<Slot>, view: MLS.GroupEngine.LeafView<Slot>
		) {
			(try leaf.leafNode.record, leaf.view)
		}

		package static func view(of leaf: Leaf) -> MLS.GroupEngine.LeafView<Slot> {
			leaf.view
		}

		/// ``ResolvedLeafNode/verify(inGroup:at:using:)``.
		package static func verifyLeaf(
			_ leaf: Leaf, groupID: Data, leafIndex: MLS.LeafIndex,
			provider: any MLS.CipherSuiteProvider
		) throws {
			try leaf.verify(inGroup: groupID, at: leafIndex, using: provider)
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
				groupContext: groupContext, roster: roster,
				currentTime: currentTime,
				using: provider)
		}
	}
}

extension MLS.Slim.LeafNode {
	/// This leaf as a tree record: its key slot, parent hash and encoding.
	var record: MLS.TreeKEM.LeafRecord<MLS.Slim.HPKEPublicKeyRef> {
		get throws {
			var parentHash: Data?
			if case .commit(let hash) = source { parentHash = hash }
			return MLS.TreeKEM.LeafRecord(
				encryptionKey: encryptionKeyRef, parentHash: parentHash,
				encoded: try mlsEncoded())
		}
	}
}
