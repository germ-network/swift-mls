import MLSCodec
import MLSGroupEngine
import MLSTreeMath

extension MLS.RFC9420.Group {
	public var roster: [MLS.RFC9420.RosterEntry] {
		core.state.roster
	}

	public func leafNode(at index: MLS.LeafIndex) throws -> MLS.RFC9420.LeafNode? {
		guard core.state.memberViews[index] != nil,
			let record = core.tree.leaf(at: index)
		else { return nil }
		return try MLS.RFC9420.LeafNode(mlsEncoded: record.encoded)
	}
}
