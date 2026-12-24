import Foundation
import MLSCodec
import MLSCrypto

extension MLS.TreeKEM {
	/// Everything the ratchet-tree algorithms read from a leaf, plus the
	/// leaf's exact wire encoding — which the tree hash covers verbatim
	/// (`optional<LeafNode>`, byte-for-byte).
	///
	/// This is a *projection* of the profile's `LeafNode`, not `LeafNode`
	/// itself: `MLSTreeKEM` must not depend on `MLSProfileRFC9420` — phase 5
	/// puts commit application in that profile target, which would call
	/// into `MLSTreeKEM`, and a dependency the other way would be a cycle.
	/// A profile whose leaf differs from RFC 9420's builds the same
	/// projection, over its own `Slot` (what a node's encryption-key slot
	/// holds: the key itself, or a commitment to it).
	///
	/// `encryptionKey`/`parentHash` are redundant with `encoded` — both are
	/// also encoded inside it — which is a real de-sync hazard if anything
	/// could construct one by hand. Fields are `let`, reachable only
	/// through `init(_:)`, so a profile builds exactly one of these per
	/// leaf, always from its own already-signed `LeafNode`'s three
	/// matching fields.
	package struct LeafRecord<Slot: NodeKeySlot>: Sendable, Equatable {
		package let encryptionKey: Slot
		/// nil iff the leaf's `leaf_node_source != commit` — a leaf that
		/// didn't just author a path has nothing to check its parent hash
		/// against yet.
		package let parentHash: Data?
		/// The profile's encoded `LeafNode`, byte-for-byte.
		package let encoded: Data

		package init(encryptionKey: Slot, parentHash: Data?, encoded: Data) {
			self.encryptionKey = encryptionKey
			self.parentHash = parentHash
			self.encoded = encoded
		}
	}

	/// `struct { NodeType node_type; select(...){ case leaf: LeafRecord
	/// leaf_node; case parent: ParentNode parent_node; }; } TreeNode;` —
	/// this component's own name for RFC 9420's `Node`, holding a leaf
	/// projection instead of a `LeafNode` (see `LeafRecord`'s doc comment).
	///
	/// `indirect` so that an optional node is one word wide: a node array
	/// then costs one word per slot, blank or not; each non-blank node lives in
	/// its own heap box.
	package indirect enum TreeNode<Slot: NodeKeySlot>: Sendable, Equatable {
		case leaf(LeafRecord<Slot>)
		case parent(ParentNode<Slot>)
	}
}
