import MLSCodec
import MLSFraming
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary

extension MLS.GroupEngine {
	/// The provisional tree after RFC 9420 §12.3, with the node sets that
	/// feed key pruning (`blankedNodes`) and the leaves Adds filled, in
	/// application order, each viewed as its proposal held it.
	package struct AppliedProposals<Slot: MLS.TreeKEM.NodeKeySlot> {
		package var tree: MLS.TreeKEM.RatchetTree<Slot>
		package var blankedNodes: Set<UInt32>
		package var added: [(leaf: MLS.LeafIndex, view: LeafView<Slot>)]
	}
}

extension MLS.GroupEngine.GroupProjection {
	/// RFC 9420 §12.3: updates, then removes, then adds, then §12.2's
	/// closing check that the resulting tree holds no duplicate signature or
	/// encryption key. Commit construction and processing both call this, so
	/// the two sides cannot land on different trees.
	package static func applyProposals(
		_ proposals: [(proposal: Proposal, sender: MLS.Sender)],
		committer: MLS.LeafIndex,
		to tree: MLS.TreeKEM.RatchetTree<Slot>
	) throws -> MLS.GroupEngine.AppliedProposals<Slot> {
		var provisionalTree = tree
		var blankedNodes: Set<UInt32> = []
		var added: [(leaf: MLS.LeafIndex, view: MLS.GroupEngine.LeafView<Slot>)] = []
		let kinds = proposals.map { kind(of: $0.proposal) }

		for (index, kind) in kinds.enumerated() {
			guard case .update = kind else { continue }
			guard case .member(let updateSender) = proposals[index].sender else {
				throw MLS.GroupError.unsupportedSender
			}
			// The same membership check the Remove path below performs, and
			// for a sharper reason. RFC 9420 §12.1.2 defines applying an
			// Update as "Replace the sender's LeafNode with the one
			// contained in the Update proposal" -- if the sender occupies no
			// leaf there is nothing to replace and the operation is
			// undefined. Historically this guard was also the only thing
			// between an out-of-range store-supplied sender and a process
			// abort (`setLeaf` grew the array unboundedly); the tree's
			// setters now throw on out-of-range indices, so this is
			// defense-in-depth with the spec-shaped error rather than the
			// sole line of defense.
			guard provisionalTree.leaf(at: updateSender) != nil else {
				throw MLS.GroupError.updateFromNonMember(leaf: updateSender)
			}
			blankedNodes.formUnion(
				MLS.TreeMath.directPath(
					from: 2 * updateSender.value,
					leafCount: provisionalTree.leafCount
				).map(\.path))
			try applyTreeEdit(kind, sender: updateSender, to: &provisionalTree)
		}

		for kind in kinds {
			guard case .remove(let removed) = kind else { continue }
			// The peer-derived half of remove validation: mls-rs errors
			// (`RemovingNonExistingMember`) rather than blanking an
			// already-blank leaf. The tree's own primitives stay
			// unconditional by design; "is this leaf a member" is context
			// only this layer has.
			guard provisionalTree.leaf(at: removed) != nil else {
				throw MLS.GroupError.removeOfNonMember(leaf: removed)
			}
			blankedNodes.insert(2 * removed.value)
			blankedNodes.formUnion(
				MLS.TreeMath.directPath(
					from: 2 * removed.value,
					leafCount: provisionalTree.leafCount
				).map(\.path))
			try applyTreeEdit(kind, sender: committer, to: &provisionalTree)
		}

		for kind in kinds {
			guard case .add(_, let leaf) = kind else { continue }
			// Positional, from `insertLeaf` itself -- content matching
			// only agreed with §7.6's positional rule while leaves were
			// unique, and the uniqueness sweep runs after this loop.
			if let addedLeaf = try applyTreeEdit(
				kind, sender: committer, to: &provisionalTree)
			{
				added.append((leaf: addedLeaf, view: view(of: leaf)))
			}
		}

		// §12.2's closing rule: the commit is invalid if "After
		// processing the Commit the ratchet tree is invalid, in
		// particular, if it contains any leaf node that is invalid
		// according to Section 7.3." The per-proposal pass above validated
		// each leaf *individually*; what only the post-application tree
		// can show is a §7.3 uniqueness violation introduced by
		// combination -- two Adds in one commit, each fine alone, sharing
		// a signature key. Join-side validation never sees this: it runs
		// once, at join.
		var postCommitSignatureKeys: Set<MLS.SignaturePublicKey> = []
		for (leafIndex, record) in provisionalTree.nonBlankLeaves() {
			let leafView = try view(decoding: record)
			guard postCommitSignatureKeys.insert(leafView.signatureKey).inserted
			else {
				throw MLS.GroupError.duplicateSignatureKey(leaf: leafIndex)
			}
		}
		// §7.3 names both leaf fields, but §12.4.2's checks do not catch an Add
		// leaf equal to a parent key. Enforcing §16.7's distinctness on the whole
		// tree here is this implementation's choice, made before any path merges.
		try provisionalTree.validateNoDuplicateEncryptionKeys()

		return MLS.GroupEngine.AppliedProposals(
			tree: provisionalTree, blankedNodes: blankedNodes, added: added)
	}

	/// Applies one add, update or remove, sent by `sender`, that has already
	/// been validated, and returns the leaf an add filled. Total over
	/// `ProposalKind`: any other kind leaves the tree unchanged and returns nil.
	///
	/// Proposal validation (does the sender have permission, is the tree
	/// state consistent with the proposal) is *not* this function's job —
	/// that's `validateProposalList`. Returns the leaf index an Add landed
	/// on — positional truth from `insertLeaf` itself, so callers never
	/// re-derive it by content matching, which is only sound while leaves
	/// are unique and the uniqueness sweep runs later.
	@discardableResult
	package static func applyTreeEdit(
		_ kind: MLS.GroupEngine.ProposalKind<Leaf, KeyPackage>,
		sender: MLS.LeafIndex,
		to tree: inout MLS.TreeKEM.RatchetTree<Slot>
	) throws -> MLS.LeafIndex? {
		var addedIndex: MLS.LeafIndex?
		switch kind {
		case .add(_, let leaf):
			let newIndex = try tree.insertLeaf(record(for: leaf))
			for step in MLS.TreeMath.directPath(
				from: 2 * newIndex.value, leafCount: tree.leafCount)
			{
				try tree.addUnmergedLeaf(newIndex, to: step.path)
			}
			addedIndex = newIndex
		case .update(let leaf):
			// The leaf gets the *new* LeafNode, not a blank -- only the
			// ancestor chain (whose keys nobody can vouch for against the
			// member's new encryption key) goes blank.
			try tree.setLeaf(sender, to: record(for: leaf))
			try tree.blankDirectPath(of: sender)
		case .remove(let removed):
			try tree.blankLeafAndDirectPath(removed)
		case .preSharedKey, .groupContextExtensions, .appDataUpdate, .reInit,
			.externalInit, .custom:
			return nil
		}
		tree.truncate()
		return addedIndex
	}
}
