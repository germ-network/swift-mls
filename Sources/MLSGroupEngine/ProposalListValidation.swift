import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary

extension MLS.GroupEngine.GroupProjection {
	/// Each non-blank leaf's capabilities, and every credential type in use,
	/// in the tree before the commit applies.
	package static func memberRoster(
		of tree: MLS.TreeKEM.RatchetTree<Slot>
	) throws -> (
		byLeaf: [MLS.LeafIndex: MLS.Capabilities], credentialTypes: Set<MLS.CredentialType>
	) {
		fatalError("unimplemented")
	}

	/// RFC 9420 §12.2's list rules and §12.1's per-proposal checks, judged
	/// against `tree` before any proposal applies. `groupRequirements` come
	/// from the group context extensions as a GroupContextExtensions proposal
	/// in this list would leave them. Returns each updated leaf's old and new
	/// view, in list order.
	package static func validateProposalList(
		_ proposals: [(proposal: Proposal, sender: MLS.Sender)],
		committer: MLS.LeafIndex,
		tree: MLS.TreeKEM.RatchetTree<Slot>,
		groupContext: MLS.GroupContext,
		groupRequirements: MLS.RequiredCapabilities?,
		currentTime: UInt64?,
		provider: any MLS.CipherSuiteProvider
	) throws -> [(
		leaf: MLS.LeafIndex, old: MLS.GroupEngine.LeafView<Slot>,
		new: MLS.GroupEngine.LeafView<Slot>
	)] {
		fatalError("unimplemented")
	}
}
