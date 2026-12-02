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
		package typealias Slot = HPKEPublicKeyRef

		package static func kind(of proposal: Proposal)
			-> MLS.GroupEngine.ProposalKind<Leaf, KeyPackage>
		{
			fatalError("unimplemented")
		}

		package static func proposalType(of proposal: Proposal) -> MLS.ProposalType {
			fatalError("unimplemented")
		}

		package static func storage(for leaf: Leaf) throws -> (
			record: MLS.TreeKEM.LeafRecord<Slot>, view: MLS.GroupEngine.LeafView<Slot>
		) {
			fatalError("unimplemented")
		}

		package static func view(of leaf: Leaf) -> MLS.GroupEngine.LeafView<Slot> {
			fatalError("unimplemented")
		}

		/// ``ResolvedLeafNode/verify(inGroup:at:using:)``.
		package static func verifyLeaf(
			_ leaf: Leaf, groupID: Data, leafIndex: MLS.LeafIndex,
			provider: any MLS.CipherSuiteProvider
		) throws {
			fatalError("unimplemented")
		}

		package static func encryptionKey(of leaf: Leaf) -> MLS.HpkePublicKey? {
			fatalError("unimplemented")
		}

		package static func validateKeyPackage(
			_ keyPackage: KeyPackage, groupContext: MLS.GroupContext,
			roster: MLS.GroupEngine.LeafPolicyRoster, currentTime: UInt64?,
			provider: any MLS.CipherSuiteProvider
		) throws {
			fatalError("unimplemented")
		}
	}
}
