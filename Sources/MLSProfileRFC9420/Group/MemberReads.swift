import MLSCodec
import MLSGroupEngine
import MLSTreeMath

extension MLS.RFC9420.Group {
	/// Provides a public API for the current members in leaf order,
	/// omitting blank leaves.
	///
	/// Each read builds and sorts the list, O(n log n) in members; keep the
	/// result when you need it more than once.
	public var roster: [MLS.RFC9420.RosterEntry] {
		core.state.roster
	}

	/// The current leaf node of the member at `index`, or nil if no member is
	/// there. Throws only if the stored leaf fails to decode.
	public func leafNode(at index: MLS.LeafIndex) throws -> MLS.RFC9420.LeafNode? {
		// `tree.leaf(at:)` overflows on indices from 2^31, so check membership first.
		guard core.state.memberViews[index] != nil,
			let record = core.tree.leaf(at: index)
		else { return nil }
		return try MLS.RFC9420.LeafNode(mlsEncoded: record.encoded)
	}
}
