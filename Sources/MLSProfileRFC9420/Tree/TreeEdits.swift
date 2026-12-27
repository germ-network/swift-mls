import MLSCodec
import MLSCrypto
import MLSGroupEngine
import MLSTreeKEM
import MLSTreeMath

extension MLS.RFC9420 {
	public enum TreeEditError: Error, Sendable, Equatable {
		/// `apply` only edits tree structure -- PSK/ReInit/ExternalInit/
		/// GroupContextExtensions proposals don't touch the tree at all,
		/// so passing one here is a caller error, not a malformed commit.
		case notATreeEditingProposal
	}
}

extension MLS.TreeKEM.RatchetTree where Slot == MLS.HpkePublicKey {
	/// Applies one already-validated Add/Update/Remove proposal, sent by
	/// `sender`, to `self`, exactly what `tree-operations.json` exercises.
	/// Proposal validation is not this function's job — that's
	/// `validateProposalList`. Returns the leaf index an Add landed on (nil
	/// for Update and Remove). Any other proposal throws
	/// `TreeEditError.notATreeEditingProposal`.
	@discardableResult
	package mutating func apply(_ proposal: MLS.RFC9420.Proposal, sender: MLS.LeafIndex)
		throws -> MLS.LeafIndex?
	{
		let kind = MLS.RFC9420.EngineProjection.kind(of: proposal)
		switch kind {
		case .add, .update, .remove: break
		default: throw MLS.RFC9420.TreeEditError.notATreeEditingProposal
		}
		var unusedMemberViews:
			[MLS.LeafIndex: MLS.GroupEngine.LeafView<MLS.HpkePublicKey>] = [:]
		return try MLS.RFC9420.EngineProjection.applyTreeEdit(
			kind, sender: sender, to: &self, memberViews: &unusedMemberViews)
	}
}
