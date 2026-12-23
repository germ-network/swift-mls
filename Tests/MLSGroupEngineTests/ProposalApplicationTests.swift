import Foundation
import MLSCodec
import MLSFraming
import MLSGroupEngine
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import Testing

/// RFC 9420 §12.3 application over a profile that is not RFC 9420.
@Suite struct ProposalApplicationTests {
	private typealias Projection = SyntheticProjection
	private let committer = MLS.LeafIndex(value: 0)

	private func member(_ index: UInt32) -> MLS.Sender { .member(MLS.LeafIndex(value: index)) }

	private func apply(
		_ proposals: [(SyntheticProposal, MLS.Sender)],
		to tree: MLS.TreeKEM.RatchetTree<TagSlot>
	) throws -> MLS.GroupEngine.AppliedProposals<TagSlot> {
		try Projection.applyProposals(
			proposals.map { (proposal: $0.0, sender: $0.1) }, committer: committer,
			to: tree, memberViews: try syntheticMembers(of: tree))
	}

	private func key(_ tree: MLS.TreeKEM.RatchetTree<TagSlot>, _ leaf: UInt32) -> String? {
		tree.leaf(at: MLS.LeafIndex(value: leaf)).map {
			String(decoding: $0.encryptionKey.tag, as: UTF8.self)
		}
	}

	private func fourLeaves() throws -> MLS.TreeKEM.RatchetTree<TagSlot> {
		try syntheticTree(["a", "b", "c", "d"].map { syntheticLeaf($0) })
	}

	@Test
	func appliesUpdatesThenRemovesThenAdds() throws {
		let applied = try apply(
			[
				(.add(syntheticKeyPackage(syntheticLeaf("e"))), .newMemberCommit),
				(.remove(MLS.LeafIndex(value: 3)), member(0)),
				(.update(syntheticLeaf("b2")), member(1)),
			], to: try fourLeaves())
		#expect(key(applied.tree, 1) == "b2")
		#expect(key(applied.tree, 3) == "e")
		#expect(applied.added.map(\.leaf) == [MLS.LeafIndex(value: 3)])
		#expect(applied.blankedNodes == [1, 3, 5, 6])
	}

	@Test
	func blankedNodesCoverUpdatedAndRemovedPathsAcrossTruncation() throws {
		let leaves: [SyntheticLeaf?] = (0..<16).map {
			(4...14).contains($0) ? nil : syntheticLeaf("k\($0)")
		}
		let applied = try apply(
			[
				(.remove(MLS.LeafIndex(value: 15)), member(0)),
				(.remove(MLS.LeafIndex(value: 1)), member(0)),
				(.update(syntheticLeaf("k3b")), member(3)),
			], to: try syntheticTree(leaves))
		#expect(applied.tree.leafCount.value == 4)
		#expect(applied.blankedNodes == [30, 29, 27, 23, 15, 2, 1, 3, 5, 7])
	}

	@Test
	func customLeafReplaceAppliesInUpdatePass() throws {
		let applied = try apply(
			[
				(.leafReplace(syntheticLeaf("b2")), member(1)),
				(.remove(MLS.LeafIndex(value: 3)), member(0)),
				(.add(syntheticKeyPackage(syntheticLeaf("e"))), .newMemberCommit),
			], to: try fourLeaves())
		#expect(key(applied.tree, 1) == "b2")
		#expect(applied.blankedNodes.isSuperset(of: [1, 3]))
	}

	@Test
	func customLeafAddAppliesInAddPass() throws {
		let applied = try apply(
			[
				(
					.leafAdd(syntheticKeyPackage(syntheticLeaf("e"))),
					.newMemberCommit
				),
				(.remove(MLS.LeafIndex(value: 3)), member(0)),
			], to: try fourLeaves())
		#expect(key(applied.tree, 3) == "e")
		#expect(applied.added.map(\.leaf) == [MLS.LeafIndex(value: 3)])
	}

	@Test
	func addedViewComesFromTheProposedLeaf() throws {
		let credential = MLS.Credential.other(
			type: MLS.CredentialType(.basic), data: Data("x".utf8))
		let applied = try apply(
			[
				(
					.add(
						syntheticKeyPackage(
							syntheticLeaf("e", credential: credential))),
					.newMemberCommit
				)
			], to: try syntheticTree([syntheticLeaf("a"), syntheticLeaf("b")]))
		#expect(applied.added.first?.view.credential == credential)
		let stored = try #require(applied.tree.leaf(at: MLS.LeafIndex(value: 2)))
		#expect(try Projection.decodeView(stored).credential != credential)
	}

	@Test
	func rejectsUpdateFromNonMemberSender() throws {
		#expect(throws: MLS.GroupError.unsupportedSender) {
			try apply(
				[(.update(syntheticLeaf("b2")), .external(0))], to: try fourLeaves()
			)
		}
	}

	@Test
	func rejectsUpdateOfBlankLeaf() throws {
		let tree = try syntheticTree([syntheticLeaf("a"), nil, syntheticLeaf("c")])
		#expect(throws: MLS.GroupError.updateFromNonMember(leaf: MLS.LeafIndex(value: 1))) {
			try apply([(.update(syntheticLeaf("b2")), member(1))], to: tree)
		}
	}

	@Test
	func rejectsRemoveOfBlankLeaf() throws {
		let tree = try syntheticTree([syntheticLeaf("a"), nil, syntheticLeaf("c")])
		#expect(throws: MLS.GroupError.removeOfNonMember(leaf: MLS.LeafIndex(value: 1))) {
			try apply([(.remove(MLS.LeafIndex(value: 1)), member(0))], to: tree)
		}
	}

	@Test
	func rejectsDuplicateSignatureKeyAfterApply() throws {
		let proposals: [(SyntheticProposal, MLS.Sender)] = [
			(
				.add(syntheticKeyPackage(syntheticLeaf("c", sigKey: "shared"))),
				.newMemberCommit
			),
			(
				.add(syntheticKeyPackage(syntheticLeaf("d", sigKey: "shared"))),
				.newMemberCommit
			),
		]
		#expect(throws: MLS.GroupError.duplicateSignatureKey(leaf: MLS.LeafIndex(value: 3)))
		{
			try apply(
				proposals,
				to: try syntheticTree([syntheticLeaf("a"), syntheticLeaf("b")]))
		}
	}

	@Test
	func rejectsDuplicateEncryptionKeyAfterApply() throws {
		let proposals: [(SyntheticProposal, MLS.Sender)] = [
			(
				.add(syntheticKeyPackage(syntheticLeaf("c", sigKey: "s1"))),
				.newMemberCommit
			),
			(
				.add(syntheticKeyPackage(syntheticLeaf("c", sigKey: "s2"))),
				.newMemberCommit
			),
		]
		#expect(throws: MLS.TreeKEM.TreeError.duplicateEncryptionKey(node: 6)) {
			try apply(
				proposals,
				to: try syntheticTree([syntheticLeaf("a"), syntheticLeaf("b")]))
		}
	}

	@Test
	func nonTreeProposalsLeaveTreeUnchanged() throws {
		let tree = try fourLeaves()
		let applied = try apply(
			[
				(
					.preSharedKey(
						MLS.PreSharedKeyIdentifier.external(
							pskID: Data(), nonce: Data())), member(1)
				),
				(.groupContextExtensions([]), member(1)),
				(.externalInit, .newMemberCommit),
				(.opaque(MLS.ProposalType(rawValue: 0xF0F0)), member(2)),
			], to: tree)
		#expect(applied.tree == tree)
		#expect(applied.blankedNodes.isEmpty)
		#expect(applied.added.isEmpty)
	}
}
