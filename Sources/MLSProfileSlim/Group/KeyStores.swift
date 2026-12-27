import MLSCodec
import MLSTreeMath

extension MLS.Slim.Group {
	/// The key slot of the tree's node at `index`, if it is not blank.
	func slot(atNode index: UInt32) -> MLS.Slim.HPKEPublicKeyRef? {
		if MLS.TreeMath.isLeaf(index) {
			return core.tree.leaf(at: MLS.LeafIndex(value: index / 2))?.encryptionKey
		}
		return core.tree.parent(at: index)?.encryptionKey
	}

	/// The key slots of the tree's non-blank nodes.
	var treeSlots: Set<MLS.Slim.HPKEPublicKeyRef> {
		Set((0..<core.tree.nodeCount).compactMap { slot(atNode: $0) })
	}

	/// Drops keys and signatures the current tree no longer references.
	mutating func pruneStores() throws {
		let tree = core.tree
		let slots = treeSlots
		let signatureRefs = Set(
			try tree.nonBlankLeaves().map {
				try MLS.Slim.LeafNode(mlsEncoded: $0.record.encoded).signatureRef
			})
		keys = keys.filter { slots.contains($0.key) }
		signatures = signatures.filter { signatureRefs.contains($0.key) }
	}
}
