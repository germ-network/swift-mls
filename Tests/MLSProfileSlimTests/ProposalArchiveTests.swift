import Foundation
import MLSCodec
import MLSCrypto
import MLSVocabulary
import SecretBytes
import Testing

@testable import MLSProfileSlim

@Suite("Saving a verified proposal")
struct ProposalArchiveTests {
	typealias Slim = MLS.Slim
	typealias Retry = CommitRetryTests
	typealias Saved = CommitArchiveTests

	static func verified(_ verification: Slim.ProposalVerification) throws
		-> Slim.VerifiedProposal
	{
		guard case .verified(let verified) = verification else {
			throw Fixture.Failure("not verified")
		}
		return verified
	}

	static func held(_ verification: Slim.ProposalVerification) throws
		-> Slim.UnresolvedMessage
	{
		guard case .unresolved(let held) = verification else {
			throw Fixture.Failure("not unresolved")
		}
		return held
	}

	/// `group` receiving a proposal, in whichever framing it was sent.
	static func verify(
		_ group: inout Slim.Group, _ provider: any MLS.CipherSuiteProvider,
		proposal message: Slim.Message, carrier: Slim.LargeObjectCarrier
	) throws -> Slim.ProposalVerification {
		if case .publicMessage(let message) = message {
			return .verified(
				try group.verifying(provider, proposal: message, carrier: carrier))
		}
		return try group.verify(
			provider, decryptingProposal: try message.asPrivate, carrier: carrier)
	}

	/// Bob's Update, sent in `framing`, and Alice's group.
	static func proposed(framing: Slim.Envelope) throws -> (
		alice: Fixture.Member, bob: Fixture.Member, a: Slim.Group,
		sent: Slim.Transition<Slim.SentProposal>
	) {
		let (alice, bob, a, b) = try Fixture.pair()
		let keys = try bob.provider.hpkeGenerateKeyPair()
		let sent = try b.proposingUpdate(
			bob.provider, encryptionKey: keys, sign: bob.sign, framing: framing)
		return (alice, bob, a, sent)
	}

	@Test("a private proposal survives a restart under the same reference")
	func aPrivateProposalSurvivesARestartUnderTheSameReference() throws {
		let p = try Self.proposed(framing: .encrypted)
		var alice = p.a
		let seen = try Self.verified(
			try Self.verify(
				&alice, p.alice.provider, proposal: p.sent.output.message,
				carrier: p.sent.output.carrier))
		let archive = try seen.archive()

		let restored = try Saved.restored(alice, p.alice)
		let loaded = try Self.verified(
			try restored.verifying(
				p.alice.provider, archived: archive, carrier: p.sent.output.carrier)
		)
		#expect(loaded.ref == seen.ref)
		#expect(loaded.proposal == seen.proposal)
		#expect(loaded.sender == seen.sender)
	}

	@Test("an archived commit naming a private proposal processes once both are loaded")
	func anArchivedCommitNamingAPrivateProposalProcessesOnceBothAreLoaded() throws {
		let s = try Retry.scenario()
		let saved = try Saved.heldArchive(s)
		let proposal = try s.proposed.verified.archive()

		let restored = try Saved.restored(saved.bob, s.bob)
		let loaded = try Self.verified(
			try restored.verifying(
				s.bob.provider, archived: proposal, carrier: s.proposed.carrier))
		let pending = try Saved.pending(
			try Saved.load(
				restored, s.bob, saved.archive, carrier: s.commit.carrier,
				verified: [loaded]))
		#expect(try pending.apply(onto: restored).group.context == s.commit.after.context)
	}

	@Test("an archived commit without its proposal is unresolved and names it")
	func anArchivedCommitWithoutItsProposalIsUnresolvedAndNamesIt() throws {
		let s = try Retry.scenario()
		let saved = try Saved.heldArchive(s)
		let held = try Saved.held(
			try Saved.load(
				try Saved.restored(saved.bob, s.bob), s.bob, saved.archive,
				carrier: s.commit.carrier))
		#expect(held.missingProposals == [s.ref])
	}

	@Test("a public proposal survives a restart")
	func aPublicProposalSurvivesARestart() throws {
		let p = try Self.proposed(framing: .clear)
		var alice = p.a
		let seen = try Self.verified(
			try Self.verify(
				&alice, p.alice.provider, proposal: p.sent.output.message,
				carrier: p.sent.output.carrier))
		let loaded = try Self.verified(
			try Saved.restored(alice, p.alice).verifying(
				p.alice.provider, archived: try seen.archive(),
				carrier: p.sent.output.carrier))
		#expect(loaded.ref == seen.ref)
	}

	@Test("this member's own sent proposal survives a restart")
	func thisMembersOwnSentProposalSurvivesARestart() throws {
		let p = try Self.proposed(framing: .encrypted)
		let restored = try Saved.restored(p.sent.group, p.bob)
		let loaded = try Self.verified(
			try restored.verifying(
				p.bob.provider, archived: try p.sent.output.verified.archive(),
				carrier: p.sent.output.carrier))
		#expect(loaded.ref == p.sent.output.verified.ref)
	}

	@Test("a proposal archive is refused after the epoch advances")
	func aProposalArchiveIsRefusedAfterTheEpochAdvances() throws {
		let s = try Retry.scenario()
		let archive = try s.proposed.verified.archive()
		let advanced = s.commit.after
		#expect(
			throws: MLS.GroupError.wrongEpoch(
				expected: advanced.context.epoch, actual: s.proposed.verified.epoch)
		) {
			_ = try advanced.verifying(
				s.alice.provider, archived: archive, carrier: s.proposed.carrier)
		}
	}

	@Test("a commit archive is refused as a proposal")
	func aCommitArchiveIsRefusedAsAProposal() throws {
		let s = try Retry.scenario()
		let saved = try Saved.heldArchive(s)
		#expect(throws: MLS.GroupError.notAProposal) {
			_ = try saved.bob.verifying(
				s.bob.provider, archived: saved.archive, carrier: s.commit.carrier)
		}
	}

	@Test("a proposal archive is refused as a commit")
	func aProposalArchiveIsRefusedAsACommit() throws {
		let s = try Retry.scenario()
		let archive = try s.proposed.verified.archive()
		#expect(throws: MLS.GroupError.notACommit) {
			_ = try Saved.load(
				s.commit.before, s.alice, archive, carrier: s.proposed.carrier)
		}
	}

	@Test("a held proposal survives a restart")
	func aHeldProposalSurvivesARestart() throws {
		let p = try Self.proposed(framing: .encrypted)
		var alice = p.a
		let verification = try Self.verify(
			&alice, p.alice.provider, proposal: p.sent.output.message, carrier: .init())
		_ = try Self.held(verification)
		let archive = try #require(try verification.archive())

		let loaded = try Self.verified(
			try Saved.restored(alice, p.alice).verifying(
				p.alice.provider, archived: archive, carrier: p.sent.output.carrier)
		)
		#expect(loaded.ref == p.sent.output.verified.ref)
	}

	@Test("a proposal with a signature_ref needs its carrier")
	func aProposalWithASignatureRefNeedsItsCarrier() throws {
		let p = try Self.proposed(framing: .clear)
		var alice = p.a
		let seen = try Self.verified(
			try Self.verify(
				&alice, p.alice.provider, proposal: p.sent.output.message,
				carrier: p.sent.output.carrier))
		let archive = try seen.archive()
		#expect(throws: Slim.UnresolvedReferences.self) {
			_ = try alice.verifying(
				p.alice.provider, archived: archive, carrier: .init())
		}
		_ = try Self.verified(
			try alice.verifying(
				p.alice.provider, archived: archive, carrier: p.sent.output.carrier)
		)
	}

	@Test("this member's own sent Update needs its carrier")
	func thisMembersOwnSentUpdateNeedsItsCarrier() throws {
		let p = try Self.proposed(framing: .encrypted)
		let archive = try p.sent.output.verified.archive()
		_ = try Self.held(
			try p.sent.group.verifying(
				p.bob.provider, archived: archive, carrier: .init()))
		_ = try Self.verified(
			try p.sent.group.verifying(
				p.bob.provider, archived: archive, carrier: p.sent.output.carrier))
	}

	@Test("altered content of a public proposal fails the signature check")
	func alteredContentOfAPublicProposalFailsTheSignatureCheck() throws {
		let p = try Self.proposed(framing: .clear)
		var alice = p.a
		let seen = try Self.verified(
			try Self.verify(
				&alice, p.alice.provider, proposal: p.sent.output.message,
				carrier: p.sent.output.carrier))
		var content = try Saved.content(try seen.archive())
		content.content.authenticatedData.append(0x01)
		#expect(throws: MLS.CryptoError.self) {
			_ = try alice.verifying(
				p.alice.provider, archived: try Saved.archive(of: content),
				carrier: p.sent.output.carrier)
		}
	}

	@Test("this member's own public proposal needs its carrier")
	func thisMembersOwnPublicProposalNeedsItsCarrier() throws {
		let p = try Self.proposed(framing: .clear)
		let archive = try p.sent.output.verified.archive()
		#expect(throws: Slim.UnresolvedReferences.self) {
			_ = try p.sent.group.verifying(
				p.bob.provider, archived: archive, carrier: .init())
		}
		_ = try Self.verified(
			try p.sent.group.verifying(
				p.bob.provider, archived: archive, carrier: p.sent.output.carrier))
	}

	@Test("a rejected proposal has no archive")
	func aRejectedProposalHasNoArchive() throws {
		let rejected = Slim.ProposalVerification.rejected(
			MLS.CommitRejection(
				sender: MLS.LeafIndex(value: 0), epoch: 1,
				reason: MLS.GroupError.notAProposal))
		#expect(try rejected.archive() == nil)
	}
}
