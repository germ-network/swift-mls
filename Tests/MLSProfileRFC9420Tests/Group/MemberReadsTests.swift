import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileRFC9420
import MLSTreeMath
import Testing

@Suite("Reading a group's members")
struct MemberReadsTests {
	private static let provider = SelfInteropTests.provider

	private func index(_ value: UInt32) -> MLS.LeafIndex { MLS.LeafIndex(value: value) }

	private func expectRoster(
		_ group: MLS.RFC9420.Group, _ members: [UInt32: SelfInteropTests.Member],
		_ location: SourceLocation = #_sourceLocation
	) {
		let roster = group.roster
		#expect(
			roster.map(\.leaf.value) == members.keys.sorted(), sourceLocation: location)
		for entry in roster {
			let member = members[entry.leaf.value]
			#expect(
				entry.presentation.credential
					== member.map { .basic(identity: $0.identity) },
				sourceLocation: location)
			#expect(
				entry.presentation.signatureKey == member?.signatureKey,
				sourceLocation: location)
		}
	}

	/// Alice, Bob and Carol's groups after Alice removes Bob from the middle leaf.
	private func afterRemovingBob() throws -> ProposalValidationTests.Trio {
		var trio = try ProposalValidationTests.trio()
		let removal = try trio.groupA.commitAndApply(
			Self.provider, proposals: [.proposal(.remove(index(1)))],
			signingKey: trio.alice.signingKey, randomness: .generate(Self.provider))
		try SelfInteropTests.processPrivate(
			&trio.groupC, Self.provider, removal.commit)
		return trio
	}

	private func restored(_ group: MLS.RFC9420.Group) throws -> MLS.RFC9420.Group {
		try MLS.RFC9420.Group.restore(from: try group.makeSnapshot(), Self.provider)
	}

	@Test("A created group's roster is its founder")
	func createdRoster() throws {
		let alice = try SelfInteropTests.member("alice")
		expectRoster(try SelfInteropTests.createGroup(alice), [0: alice])
	}

	@Test("Committer and joiners read the same members, themselves included")
	func committedAndJoinedRoster() throws {
		let trio = try ProposalValidationTests.trio()
		let members: [UInt32: SelfInteropTests.Member] = [
			0: trio.alice, 1: trio.bob, 2: trio.carol,
		]
		expectRoster(trio.groupA, members)
		expectRoster(trio.groupB, members)
		expectRoster(trio.groupC, members)
	}

	@Test("A removed member leaves the roster of sender, receiver and restored groups")
	func rosterAfterRemove() throws {
		let trio = try afterRemovingBob()
		let members: [UInt32: SelfInteropTests.Member] = [0: trio.alice, 2: trio.carol]
		expectRoster(trio.groupA, members)
		expectRoster(trio.groupC, members)
		expectRoster(try restored(trio.groupA), members)
		expectRoster(try restored(trio.groupC), members)
	}

	@Test("A created group reads back its founder's leaf node")
	func createdLeafNode() throws {
		let alice = try SelfInteropTests.member("alice")
		let group = try SelfInteropTests.createGroup(alice)
		#expect(try group.leafNode(at: index(0)) == alice.keyPackage.leafNode)
	}

	@Test("An added member's leaf node is the one from its key package")
	func addedLeafNode() throws {
		let trio = try ProposalValidationTests.trio()
		for group in [trio.groupA, trio.groupB, trio.groupC, try restored(trio.groupC)] {
			#expect(try group.leafNode(at: index(1)) == trio.bob.keyPackage.leafNode)
			#expect(try group.leafNode(at: index(2)) == trio.carol.keyPackage.leafNode)
		}
	}

	@Test("A path commit replaces the committer's leaf node at every member")
	func leafNodeAfterPathCommit() throws {
		var trio = try ProposalValidationTests.trio()
		let before = try #require(try trio.groupA.leafNode(at: index(0)))
		let commit = try trio.groupA.commitAndApply(
			Self.provider, proposals: [], signingKey: trio.alice.signingKey,
			randomness: .generate(Self.provider))
		try SelfInteropTests.processPrivate(&trio.groupB, Self.provider, commit.commit)
		try SelfInteropTests.processPrivate(&trio.groupC, Self.provider, commit.commit)

		let after = try #require(try trio.groupA.leafNode(at: index(0)))
		#expect(after.encryptionKey != before.encryptionKey)
		#expect(after.signatureKey == trio.alice.signatureKey)
		#expect(try trio.groupB.leafNode(at: index(0)) == after)
		#expect(try trio.groupC.leafNode(at: index(0)) == after)
		#expect(try restored(trio.groupB).leafNode(at: index(0)) == after)
	}

	@Test("A blank leaf has no leaf node, and its neighbours still do")
	func blankLeafNode() throws {
		let trio = try afterRemovingBob()
		for group in [trio.groupA, trio.groupC, try restored(trio.groupC)] {
			#expect(try group.leafNode(at: index(1)) == nil)
			#expect(try group.leafNode(at: index(2)) == trio.carol.keyPackage.leafNode)
		}
	}

	@Test(
		"An index past the tree has no leaf node",
		arguments: [1, 1 << 24, 1 << 31, UInt32.max])
	func outOfRangeLeafNode(value: UInt32) throws {
		let alice = try SelfInteropTests.member("alice")
		let group = try SelfInteropTests.createGroup(alice)
		try #require(try group.leafNode(at: index(0)) != nil)
		#expect(try group.leafNode(at: index(value)) == nil)
	}
}
