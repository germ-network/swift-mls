import Crypto
import Foundation
import MLSCodec
import MLSCrypto
import MLSGroupEngine
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import Testing

/// The provisional GroupContext a commit's path secrets are encrypted to:
/// RFC 9420's, or one whose tree hash treats the committer's leaf as blank.
@Suite struct PathEncryptionContextTests {
	typealias Mode = MLS.GroupEngine.PathEncryptionContext
	typealias Core = MLS.GroupEngine.Core<SyntheticProjection>

	private let harness = CommitConstructionTests()

	private func index(_ value: UInt32) -> MLS.LeafIndex { harness.index(value) }

	/// What a construct or receive under one context leaves behind: the
	/// delta's copyable parts (the delta itself cannot cross a task-local
	/// scope), and the group it applies onto.
	struct Outcome {
		var tag: MLS.ConfirmationTag?
		var newContext: MLS.GroupContext
		var newTree: MLS.TreeKEM.RatchetTree<TagSlot>
		var receiverKeys: [UInt32: MLS.HpkeSecretKey]?
		var next: CommitConstructionTests.Group?
	}

	private func construct(
		_ group: CommitConstructionTests.Group, _ mode: Mode, committer: UInt32 = 0,
		proposals: [SyntheticProposal] = [], trace: CommitConstructionTests.Trace
	) throws -> Outcome {
		try SyntheticProjection.$context.withValue(mode) {
			let constructed = try harness.construct(
				group, committer: committer, proposals: proposals, trace: trace)
			let tag = constructed.confirmationTag
			let delta = harness.delta(constructed)
			let (newContext, newTree) = (delta.newContext, delta.newTree)
			let (core, memberships) = try delta.apply(
				onto: group.core, memberships: group.memberships)
			return Outcome(
				tag: tag, newContext: newContext, newTree: newTree,
				next: CommitConstructionTests.Group(
					core: core, memberships: memberships,
					provider: group.provider,
					keys: group.keys))
		}
	}

	private func receive(
		_ group: CommitConstructionTests.Group, _ mode: Mode,
		trace: CommitConstructionTests.Trace, tag: MLS.ConfirmationTag,
		receiver: UInt32, committer: UInt32 = 0, proposals: [SyntheticProposal] = []
	) throws -> Outcome {
		let membership = MLS.Membership(
			leafIndex: index(receiver),
			secretKeys: [2 * receiver: group.keys[Int(receiver)].0])
		return try SyntheticProjection.$context.withValue(mode) {
			let delta = try group.core.validatedCommit(
				harness.input(
					trace, committer: committer, proposals: proposals, tag: tag),
				memberships: [membership], psk: { _ in nil }, currentTime: nil,
				provider: group.provider
			).takeDelta()
			return Outcome(
				newContext: delta.newContext, newTree: delta.newTree,
				receiverKeys: delta.newSecretKeysByLeaf[index(receiver)])
		}
	}

	@Test(
		"a committer-leaf-blank commit round-trips to every recipient",
		arguments: [UInt32(0), 2])
	func committerLeafBlankRoundTrips(committer: UInt32) throws {
		let group = try harness.makeGroup(leaves: 3, locals: [committer])
		let trace = CommitConstructionTests.Trace()
		let proposals = [harness.newMember()]
		let mine = try construct(
			group, .committerLeafBlank, committer: committer, proposals: proposals,
			trace: trace)
		let tag = try #require(mine.tag)

		for receiver in (0..<UInt32(3)) where receiver != committer {
			let theirs = try receive(
				group, .committerLeafBlank, trace: trace, tag: tag,
				receiver: receiver,
				committer: committer, proposals: proposals)
			#expect(mine.newContext == theirs.newContext)
			#expect(
				try mine.newTree.treeHash(group.provider)
					== theirs.newTree.treeHash(group.provider))
			#expect(theirs.receiverKeys != nil)
		}
	}

	@Test(
		"a path encrypted under one context fails HPKE open under the other, in both directions"
	)
	func fullLeafContextCannotDecrypt() throws {
		let group = try harness.makeGroup(leaves: 3, locals: [0])
		for (sent, received) in [
			(Mode.committerLeafBlank, Mode.rfc9420), (.rfc9420, .committerLeafBlank),
		] {
			let trace = CommitConstructionTests.Trace()
			let tag = try #require(construct(group, sent, trace: trace).tag)
			// The backend reports a failed open differently (CryptoKit:
			// `.authenticationFailure`; BoringSSL: `.underlyingCoreCryptoError`),
			// so pin the domain; the same-context round trip pins the cause.
			#expect(throws: CryptoKitError.self) {
				_ = try receive(
					group, received, trace: trace, tag: tag, receiver: 1)
			}
		}
	}

	@Test(
		"the leaf is signed with the encrypted path only under the committer-leaf-blank context"
	)
	func signLeafSeesEncryptedPath() throws {
		let group = try harness.makeGroup(leaves: 3, locals: [0])

		let full = CommitConstructionTests.Trace()
		_ = try construct(group, .rfc9420, trace: full)
		#expect(full.encryptedPath == nil)
		#expect(full.askedBeforeSigning == 0)

		let blank = CommitConstructionTests.Trace()
		_ = try construct(group, .committerLeafBlank, trace: blank)
		let framed = try #require(blank.framedPath)
		#expect(blank.encryptedPath == framed.nodes)
		#expect(!framed.nodes.isEmpty)
		#expect(blank.askedBeforeSigning == blank.askedNodes.count)
		#expect(!blank.askedNodes.isEmpty)
	}

	@Test("the committer-leaf-blank tree hash equals the hash with that leaf removed")
	func blankLeafTreeHashMatchesRemovedLeaf() throws {
		let group = try harness.makeGroup(leaves: 4, locals: [0, 1, 2, 3])
		// Every committer, the rightmost included, with a different leaf
		// unmerged under each non-blank ancestor, as a leaf added since the
		// ancestor's last path would be.
		for committer in 0..<UInt32(4) {
			let outcome = try construct(
				group, .committerLeafBlank, committer: committer,
				trace: CommitConstructionTests.Trace())
			var tree = outcome.newTree
			let added = (committer + 1) % 4
			let addedPath = MLS.TreeMath.directPath(
				from: 2 * added, leafCount: tree.leafCount)
			for step in addedPath where tree.parent(at: step.path) != nil {
				try tree.addUnmergedLeaf(index(added), to: step.path)
			}

			var removed = tree
			try removed.setLeaf(index(committer), to: nil)
			let root = MLS.TreeMath.root(leafCount: tree.leafCount)
			#expect(
				try tree.treeHash(
					at: root, filteredUnmergedLeaves: [index(committer)],
					group.provider)
					== removed.treeHash(group.provider))
			#expect(
				try tree.treeHash(group.provider)
					!= removed.treeHash(group.provider))
		}
	}
}
