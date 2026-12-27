import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import SecretBytes
import Testing

@testable import MLSProfileRFC9420

@Suite("Saving a verified proposal")
struct ProposalArchiveTests {
	typealias Group = MLS.RFC9420.Group
	typealias Retry = CommitRetryTests
	typealias Saved = CommitArchiveTests
	static let provider = Retry.provider

	/// Bob's private Update, opened by `receiver`.
	static func opened(
		_ pair: ProposalValidationTests.Pair, by receiver: inout Group
	) throws -> (
		bob: Group, sent: MLS.RFC9420.SentProposal, verified: MLS.RFC9420.VerifiedProposal
	) {
		var bob = pair.groupB
		let sent = try bob.proposeUpdate(Self.provider, signingKey: pair.bob.signingKey)
		guard case .privateMessage(let framed) = sent.message else {
			throw Retry.Shape.unexpected
		}
		return (bob, sent, try receiver.verify(Self.provider, decryptingProposal: framed))
	}

	@Test("a private proposal survives a restart under the same reference")
	func aPrivateProposalSurvivesARestartUnderTheSameReference() throws {
		let pair = try ProposalValidationTests.pair()
		var alice = pair.groupA
		let opened = try Self.opened(pair, by: &alice)
		let archive = try opened.verified.archive()

		let restored = try Saved.restored(alice)
		let loaded = try restored.verifying(Self.provider, archived: archive)
		var store = MLS.RFC9420.ProposalStore()
		#expect(try store.insert(loaded, Self.provider) == opened.sent.ref)
		#expect(loaded.proposal == opened.verified.proposal)
		#expect(loaded.sender == opened.verified.sender)
	}

	/// Carol opens Bob's private Update, then validates Alice's private commit naming it.
	struct Named {
		var carol: Group
		var proposal: SecretArchive
		var ref: MLS.HashReference
		var commit: Retry.Sent
		var store: MLS.RFC9420.ProposalStore
	}

	static func named() throws -> Named {
		let trio = try ProposalValidationTests.trio()
		var alice = trio.groupA
		var carol = trio.groupC
		var bob = trio.groupB
		let sent = try bob.proposeUpdate(Self.provider, signingKey: trio.bob.signingKey)
		guard case .privateMessage(let framed) = sent.message else {
			throw Retry.Shape.unexpected
		}
		var aliceStore = MLS.RFC9420.ProposalStore()
		try aliceStore.insert(
			try alice.verify(Self.provider, decryptingProposal: framed), Self.provider)
		let commit = try Retry.send(
			alice, as: trio.alice, proposals: [.reference(sent.ref)], store: aliceStore)
		let atCarol = try carol.verify(Self.provider, decryptingProposal: framed)
		var store = MLS.RFC9420.ProposalStore()
		try store.insert(atCarol, Self.provider)
		return Named(
			carol: carol, proposal: try atCarol.archive(), ref: sent.ref,
			commit: commit,
			store: store)
	}

	@Test("an archived commit naming a private proposal processes once both are loaded")
	func anArchivedCommitNamingAPrivateProposalProcessesOnceBothAreLoaded() throws {
		let n = try Self.named()
		var carol = n.carol
		let validation = try Retry.validate(&carol, n.commit.message, store: n.store)
		let archive = try Saved.archive(validation)
		_ = try Retry.pending(validation)

		let restored = try Saved.restored(carol)
		var store = MLS.RFC9420.ProposalStore()
		try store.insert(
			try restored.verifying(Self.provider, archived: n.proposal), Self.provider)
		let pending = try Retry.pending(try Saved.load(restored, archive, store: store))
		try Retry.expectConverged(
			try pending.apply(onto: restored).group, n.commit.advanced)
	}

	@Test("an archived commit without its proposal is unresolved and names it")
	func anArchivedCommitWithoutItsProposalIsUnresolvedAndNamesIt() throws {
		let n = try Self.named()
		var carol = n.carol
		let validation = try Retry.validate(&carol, n.commit.message, store: n.store)
		let archive = try Saved.archive(validation)
		_ = try Retry.pending(validation)

		let held = try Retry.held(try Saved.load(try Saved.restored(carol), archive))
		#expect(held.missingProposals == [n.ref])
	}

	@Test("a public proposal survives a restart")
	func aPublicProposalSurvivesARestart() throws {
		let pair = try ProposalValidationTests.pair()
		var bob = pair.groupB
		let sent = try bob.proposeUpdate(
			Self.provider, signingKey: pair.bob.signingKey, framing: .publicMessage)
		guard case .publicMessage(let message) = sent.message else {
			throw Retry.Shape.unexpected
		}
		let verified = try pair.groupA.verifying(Self.provider, proposal: message)
		let archive = try verified.archive()

		let loaded = try Saved.restored(pair.groupA).verifying(
			Self.provider, archived: archive)
		var store = MLS.RFC9420.ProposalStore()
		#expect(try store.insert(loaded, Self.provider) == sent.ref)
	}

	@Test("this member's own sent proposal survives a restart")
	func thisMembersOwnSentProposalSurvivesARestart() throws {
		let pair = try ProposalValidationTests.pair()
		var bob = pair.groupB
		let sent = try bob.proposeUpdate(Self.provider, signingKey: pair.bob.signingKey)
		let archive = try sent.verified.archive()

		let loaded = try Saved.restored(bob).verifying(Self.provider, archived: archive)
		var store = MLS.RFC9420.ProposalStore()
		#expect(try store.insert(loaded, Self.provider) == sent.ref)
	}

	@Test("a proposal archive is refused after the epoch advances")
	func aProposalArchiveIsRefusedAfterTheEpochAdvances() throws {
		let pair = try ProposalValidationTests.pair()
		var alice = pair.groupA
		let opened = try Self.opened(pair, by: &alice)
		let archive = try opened.verified.archive()
		let advanced = try Retry.send(alice, as: pair.alice, proposals: []).advanced
		#expect(
			throws: MLS.GroupError.wrongEpoch(
				expected: advanced.context.epoch, actual: 1)
		) {
			_ = try advanced.verifying(Self.provider, archived: archive)
		}
	}

	@Test("a commit archive is refused as a proposal")
	func aCommitArchiveIsRefusedAsAProposal() throws {
		let s = try Retry.scenario()
		let saved = try Saved.heldArchive(s)
		#expect(throws: MLS.GroupError.notAProposal) {
			_ = try saved.bob.verifying(Self.provider, archived: saved.archive)
		}
	}

	@Test("a proposal archive is refused as a commit")
	func aProposalArchiveIsRefusedAsACommit() throws {
		let pair = try ProposalValidationTests.pair()
		var alice = pair.groupA
		let opened = try Self.opened(pair, by: &alice)
		let archive = try opened.verified.archive()
		#expect(throws: MLS.GroupError.notACommit) {
			_ = try Saved.load(alice, archive)
		}
	}
}
