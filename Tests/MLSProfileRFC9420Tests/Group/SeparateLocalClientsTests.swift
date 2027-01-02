import Foundation
import MLSCodec
import MLSCrypto
import Testing

@testable import MLSProfileRFC9420

@Suite("Two local clients in one group")
struct SeparateLocalClientsTests {
	typealias Group = MLS.RFC9420.Group
	static let provider = TrioFixture.provider

	@Test("both clients process the same commit and reach the same epoch")
	func bothClientsProcessOneCommit() throws {
		var t = try TrioFixture.trio()
		let commit = try TrioFixture.remoteCommit(&t.carolView, t.carol)
		for view in [\TrioFixture.Trio.aliceView, \.bobView] {
			try t[keyPath: view].process(
				Self.provider, commit: commit, proposals: .init(), psk: { _ in nil }
			)
		}
		#expect(t.aliceView.context == t.carolView.context)
		#expect(t.bobView.context == t.carolView.context)
		#expect(
			t.aliceView.epoch.epochAuthenticator == t.bobView.epoch.epochAuthenticator)
	}

	@Test("one client's commit reaches the other as an ordinary member's")
	func oneClientProcessesTheOthersCommit() throws {
		var t = try TrioFixture.trio()
		let commit = try TrioFixture.remoteCommit(&t.bobView, t.bob)
		try t.aliceView.process(
			Self.provider, commit: commit, proposals: .init(), psk: { _ in nil })
		#expect(
			t.aliceView.epoch.epochAuthenticator == t.bobView.epoch.epochAuthenticator)
	}

	@Test("one client can read the other's messages but not its own")
	func oneClientReadsTheOthersMessages() throws {
		var t = try TrioFixture.trio()
		let payload = Data("from alice".utf8)
		let message = try t.aliceView.protect(
			Self.provider, applicationData: payload, signingKey: t.alice.signingKey)
		let opened = try t.bobView.unprotect(Self.provider, message: message)
		#expect(opened.applicationData == payload)
		#expect(throws: MLS.RFC9420.GroupError.cannotDecryptOwnMessage) {
			try t.aliceView.unprotect(Self.provider, message: message)
		}
	}

	@Test("a commit validated by one client cannot be applied to the other's group")
	func pendingCommitIsRefusedByTheOtherClient() throws {
		var t = try TrioFixture.trio()
		let commit = try TrioFixture.remoteCommit(&t.carolView, t.carol)
		let pending = try t.aliceView.validating(
			Self.provider, commit: commit, proposals: .init(), psk: { _ in nil })
		#expect(pending.base == t.bobView.context)
		do {
			_ = try pending.apply(onto: t.bobView)
			Issue.record("expected localClientMismatch")
		} catch MLS.RFC9420.GroupError.localClientMismatch {}
	}

	@Test("a client that cannot process a commit does not hold back the other")
	func oneClientFailingLeavesTheOtherAdvancing() throws {
		var t = try TrioFixture.trio()
		let base = t.bobView.context
		t.bobView.localClient.secretKeys = [:]
		let commit = try TrioFixture.remoteCommit(&t.carolView, t.carol)
		#expect(throws: (any Error).self) {
			try t.bobView.process(
				Self.provider, commit: commit, proposals: .init(),
				psk: { _ in nil })
		}
		try t.aliceView.process(
			Self.provider, commit: commit, proposals: .init(), psk: { _ in nil })
		#expect(t.bobView.context == base)
		#expect(t.aliceView.context == t.carolView.context)
	}

	@Test("removing one client ends its group and leaves the other a member")
	func removingOneClientLeavesTheOther() throws {
		var t = try TrioFixture.trio()
		let bobLeaf = t.bobView.myLeafIndex
		let base = t.bobView.context
		let sent = try t.carolView.commitAndApply(
			Self.provider, proposals: [.proposal(.remove(bobLeaf))],
			signingKey: t.carol.signingKey, randomness: .generate(Self.provider),
			framing: .publicMessage)
		guard case .publicMessage(let commit) = sent.commit else {
			throw TrioFixture.TestError.expectedPublicCommit
		}
		let removal = MLS.CommitEffect.membershipRemoved(
			leaf: bobLeaf, committer: t.carolView.myLeafIndex)

		let bobPending = try t.bobView.validating(
			Self.provider, commit: commit, proposals: .init(), psk: { _ in nil })
		#expect(bobPending.effects.events.contains(removal))
		#expect(try bobPending.apply(onto: t.bobView).group.context == base)

		let alicePending = try t.aliceView.validating(
			Self.provider, commit: commit, proposals: .init(), psk: { _ in nil })
		#expect(alicePending.effects.events.contains(.removed(leaf: bobLeaf)))
		#expect(!alicePending.effects.events.contains(removal))
		#expect(
			try alicePending.apply(onto: t.aliceView).group.context
				== t.carolView.context)
	}

	@Test("each client's saved group restores to its own leaf")
	func eachClientRestoresToItsOwnLeaf() throws {
		let t = try TrioFixture.trio()
		for view in [t.aliceView, t.bobView] {
			let restored = try Group.restore(from: try view.archive(), Self.provider)
			#expect(restored.myLeafIndex == view.myLeafIndex)
			#expect(try restored.makeSnapshot() == view.makeSnapshot())
		}
	}

	@Test("a snapshot holding two local clients is refused")
	func restoreRefusesTwoLocalClients() throws {
		let t = try TrioFixture.trio()
		var snapshot = try t.aliceView.makeSnapshot()
		snapshot.localClients.entries.merge(
			try t.bobView.makeSnapshot().localClients.entries
		) { first, _ in first }
		#expect(snapshot.localClients.entries.count == 2)
		#expect(throws: MLS.SnapshotError.multipleLocalClients(count: 2)) {
			_ = try Group.restore(from: snapshot, Self.provider)
		}
	}
}
