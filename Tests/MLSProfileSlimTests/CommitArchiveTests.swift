import Foundation
import MLSCodec
import MLSCrypto
import MLSVocabulary
import SecretBytes
import Testing

@testable import MLSProfileSlim

@Suite("Saving a received commit")
struct CommitArchiveTests {
	typealias Slim = MLS.Slim
	typealias Retry = CommitRetryTests

	static func same(_ lhs: SecretArchive, _ rhs: SecretArchive) throws -> Bool {
		let left = try Slim.HandshakeArchive.loaded(lhs)
		let right = try Slim.HandshakeArchive.loaded(rhs)
		return left.content == right.content && left.lifetimeCheck == right.lifetimeCheck
	}

	static func validate(
		_ group: inout Slim.Group, _ member: Fixture.Member, _ message: Slim.Message,
		carrier: Slim.LargeObjectCarrier, verified: [Slim.VerifiedProposal] = [],
		psk: Retry.Resolver = { _ in nil },
		lifetimeCheck: MLS.LifetimeCheck = .unchecked
	) throws -> Slim.CommitValidation {
		try group.validate(
			member.provider, decryptingCommit: try message.asPrivate, carrier: carrier,
			verifiedProposals: verified, psk: psk, lifetimeCheck: lifetimeCheck)
	}

	static func archive(_ validation: borrowing Slim.CommitValidation) throws -> SecretArchive {
		try #require(try validation.archive())
	}

	static func load(
		_ group: Slim.Group, _ member: Fixture.Member, _ archive: SecretArchive,
		carrier: Slim.LargeObjectCarrier, verified: [Slim.VerifiedProposal] = [],
		psk: Retry.Resolver = { _ in nil }
	) throws -> Slim.CommitValidation {
		try group.validating(
			member.provider, archived: archive, carrier: carrier,
			verifiedProposals: verified, psk: psk)
	}

	static func restored(_ group: Slim.Group, _ member: Fixture.Member) throws -> Slim.Group {
		try Slim.Group.restore(
			from: try group.archive(), member.provider, leafAuthentication: .standard,
			classifier: .opaque, postCommitCheck: nil)
	}

	static func archive(
		of content: Slim.AuthenticatedContent, format: UInt64? = nil,
		lifetimeCheck: MLS.LifetimeCheck? = nil
	) throws -> SecretArchive {
		try SecretArchive(
			encoding: MLS.GroupEngine.HandshakeArchive(
				format: format ?? Slim.HandshakeArchive.currentFormat,
				content: content.mlsEncoded(), lifetimeCheck: lifetimeCheck))
	}

	static func content(_ archive: SecretArchive) throws -> Slim.AuthenticatedContent {
		try Slim.HandshakeArchive.loaded(archive).content
	}

	static func pending(_ validation: consuming Slim.CommitValidation) throws
		-> Slim.PendingCommit
	{
		switch consume validation {
		case .pending(let pending): return pending
		case .rejected: throw Fixture.Failure("not pending")
		case .unresolved: throw Fixture.Failure("not pending")
		@unknown default: throw Fixture.Failure("not pending")
		}
	}

	static func held(_ validation: consuming Slim.CommitValidation) throws
		-> Slim.UnresolvedMessage
	{
		switch consume validation {
		case .unresolved(let held): return held
		case .pending: throw Fixture.Failure("not unresolved")
		case .rejected: throw Fixture.Failure("not unresolved")
		@unknown default: throw Fixture.Failure("not unresolved")
		}
	}

	/// Bob's held commit, archived with his group saved alongside.
	static func heldArchive(_ s: Retry.Scenario) throws -> (
		bob: Slim.Group, archive: SecretArchive
	) {
		var bob = s.bobGroup
		let validation = try validate(
			&bob, s.bob, s.commit.message, carrier: s.commit.carrier)
		return (bob, try archive(validation))
	}

	@Test("a held commit survives a restart and advances the epoch")
	func aHeldCommitSurvivesARestartAndAdvancesTheEpoch() throws {
		let s = try Retry.scenario()
		let saved = try Self.heldArchive(s)
		let restored = try Self.restored(saved.bob, s.bob)
		let pending = try Self.pending(
			try Self.load(
				restored, s.bob, saved.archive, carrier: s.commit.carrier,
				verified: [s.proposed.verified]))
		let applied = try pending.apply(onto: restored).group
		#expect(applied.context == s.commit.after.context)
	}

	@Test("a pending commit survives a restart and applies to the same group archive")
	func aPendingCommitSurvivesARestartAndAppliesToTheSameGroupArchive() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice, framing: .encrypted)
		var live = b
		let validation = try Self.validate(
			&live, bob, sent.message, carrier: sent.carrier)
		let archive = try Self.archive(validation)
		let pending = try Self.pending(validation)
		_ = try live.protect(
			bob.provider, applicationData: Data("after".utf8), sign: bob.sign)

		let restored = try Self.restored(live, bob)
		let loaded = try Self.pending(
			try Self.load(restored, bob, archive, carrier: sent.carrier))
		let original = try pending.apply(onto: live).group
		let reloaded = try loaded.apply(onto: restored).group
		#expect(try original.makeSnapshot() == reloaded.makeSnapshot())
		#expect(reloaded.context == sent.after.context)

		var again = restored
		#expect(throws: MLS.GroupError.generationAlreadyConsumed(generation: 0)) {
			_ = try Self.validate(&again, bob, sent.message, carrier: sent.carrier)
		}
	}

	@Test("a pending commit applying this member's own Update survives a restart")
	func aPendingCommitApplyingThisMembersOwnUpdateSurvivesARestart() throws {
		let s = try Retry.scenario()
		var bob = s.bobGroup
		let validation = try Self.validate(
			&bob, s.bob, s.commit.message, carrier: s.commit.carrier,
			verified: [s.proposed.verified])
		let archive = try Self.archive(validation)
		let pending = try Self.pending(validation)

		let restored = try Self.restored(bob, s.bob)
		let loaded = try Self.pending(
			try Self.load(
				restored, s.bob, archive, carrier: s.commit.carrier,
				verified: [s.proposed.verified]))
		let original = try pending.apply(onto: bob).group
		let reloaded = try loaded.apply(onto: restored).group
		#expect(try original.makeSnapshot() == reloaded.makeSnapshot())
		#expect(reloaded.context == s.commit.after.context)
	}

	@Test("a pending commit with an external PSK survives a restart")
	func aPendingCommitWithAnExternalPSKSurvivesARestart() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let id = Retry.externalID("saved", alice)
		let resolve = Retry.resolver([id], alice)
		let sent = try Fixture.commit(
			a, alice, proposals: [.proposal(.preSharedKey(id))], framing: .encrypted,
			psk: resolve)
		var live = b
		let validation = try Self.validate(
			&live, bob, sent.message, carrier: sent.carrier, psk: resolve)
		let archive = try Self.archive(validation)
		_ = try Self.pending(validation)

		let restored = try Self.restored(live, bob)
		let loaded = try Self.pending(
			try Self.load(restored, bob, archive, carrier: sent.carrier, psk: resolve))
		#expect(try loaded.apply(onto: restored).group.context == sent.after.context)
	}

	@Test("an archived commit without its PSK is unresolved and loads again")
	func anArchivedCommitWithoutItsPSKIsUnresolvedAndLoadsAgain() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let id = Retry.externalID("missing", alice)
		let resolve = Retry.resolver([id], alice)
		let sent = try Fixture.commit(
			a, alice, proposals: [.proposal(.preSharedKey(id))], framing: .encrypted,
			psk: resolve)
		var live = b
		let validation = try Self.validate(
			&live, bob, sent.message, carrier: sent.carrier, psk: resolve)
		let archive = try Self.archive(validation)
		_ = try Self.pending(validation)

		let held = try Self.held(
			try Self.load(live, bob, archive, carrier: sent.carrier))
		#expect(held.preSharedKeyFailures.map(\.id) == [id])
		let again = try Self.archive(Slim.CommitValidation.unresolved(held))
		let pending = try Self.pending(
			try Self.load(live, bob, again, carrier: sent.carrier, psk: resolve))
		#expect(try pending.apply(onto: live).group.context == sent.after.context)
	}

	@Test("a pending commit removing this member loads with the removal")
	func aPendingCommitRemovingThisMemberLoadsWithTheRemoval() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(
			a, alice, proposals: [.proposal(.remove(MLS.LeafIndex(value: 1)))],
			framing: .encrypted)
		var live = b
		let validation = try Self.validate(
			&live, bob, sent.message, carrier: sent.carrier)
		let archive = try Self.archive(validation)
		_ = try Self.pending(validation)

		let loaded = try Self.pending(
			try Self.load(
				try Self.restored(live, bob), bob, archive, carrier: sent.carrier))
		#expect(
			loaded.effects.events.contains(
				.membershipRemoved(
					leaf: MLS.LeafIndex(value: 1),
					committer: MLS.LeafIndex(value: 0))))
	}

	@Test("a pending commit loads after an added KeyPackage expires")
	func aPendingCommitLoadsAfterAnAddedKeyPackageExpires() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(
			identity: "carol", lifetime: MLS.Lifetime(notBefore: 0, notAfter: 100))
		let sent = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier,
			framing: .encrypted)
		var live = b
		let validation = try Self.validate(
			&live, bob, sent.message, carrier: sent.carrier,
			lifetimeCheck: .at(unixSeconds: 50))
		let archive = try Self.archive(validation)
		_ = try Self.pending(validation)
		#expect(
			try Slim.HandshakeArchive.loaded(archive).lifetimeCheck
				== .at(unixSeconds: 50))
		_ = try Self.pending(
			try Self.load(
				try Self.restored(live, bob), bob, archive, carrier: sent.carrier))
	}

	@Test("a held commit saves the lifetime check it was validated under")
	func aHeldCommitSavesTheLifetimeCheckItWasValidatedUnder() throws {
		let s = try Retry.scenario()
		var bob = s.bobGroup
		let validation = try Self.validate(
			&bob, s.bob, s.commit.message, carrier: s.commit.carrier,
			lifetimeCheck: .at(unixSeconds: 200))
		#expect(
			try Slim.HandshakeArchive.loaded(Self.archive(validation)).lifetimeCheck
				== .at(unixSeconds: 200))
	}

	@Test("a commit archive for another group is refused")
	func aCommitArchiveForAnotherGroupIsRefused() throws {
		let s = try Retry.scenario()
		let saved = try Self.heldArchive(s)
		var content = try Self.content(saved.archive)
		content.content.groupID.append(0x01)
		#expect(throws: MLS.GroupError.wrongGroup) {
			_ = try Self.load(
				saved.bob, s.bob, try Self.archive(of: content),
				carrier: s.commit.carrier)
		}
	}

	@Test("a commit archive is refused once another commit has applied")
	func aCommitArchiveIsRefusedOnceAnotherCommitHasApplied() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice, framing: .encrypted)
		var live = b
		let validation = try Self.validate(
			&live, bob, sent.message, carrier: sent.carrier)
		let archive = try Self.archive(validation)
		let advanced = try Self.pending(validation).apply(onto: live).group
		#expect(
			throws: MLS.GroupError.wrongEpoch(
				expected: advanced.context.epoch, actual: 1)
		) {
			_ = try Self.load(advanced, bob, archive, carrier: sent.carrier)
		}
	}

	@Test("a rejected commit has no archive")
	func aRejectedCommitHasNoArchive() throws {
		let s = try Retry.scenario()
		let verified = s.proposed.verified
		let stale = Slim.VerifiedProposal(
			sender: verified.sender, epoch: verified.epoch + 7,
			groupID: verified.groupID, proposal: verified.proposal, ref: verified.ref,
			resolved: verified.resolved, content: verified.content)
		var bob = s.bobGroup
		let validation = try Self.validate(
			&bob, s.bob, s.commit.message, carrier: s.commit.carrier, verified: [stale])
		#expect(try validation.archive() == nil)
		guard case .rejected = validation else { throw Fixture.Failure("not rejected") }
	}

	@Test("archiving a loaded pending or unresolved commit gives the same bytes")
	func archivingALoadedPendingOrUnresolvedCommitGivesTheSameBytes() throws {
		let s = try Retry.scenario()
		let saved = try Self.heldArchive(s)
		let loadedHeld = try Self.load(
			saved.bob, s.bob, saved.archive, carrier: s.commit.carrier)
		#expect(try Self.same(Self.archive(loadedHeld), saved.archive))

		let pending = try Self.load(
			saved.bob, s.bob, saved.archive, carrier: s.commit.carrier,
			verified: [s.proposed.verified])
		#expect(try Self.same(Self.archive(pending), saved.archive))
	}

	@Test("lowering retention before loading a resumption PSK commit rejects it")
	func loweringRetentionBeforeLoadingAResumptionPSKCommitRejectsIt() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let first = try Fixture.commit(a, alice, framing: .encrypted)
		var live = b
		live = try Self.pending(
			try Self.validate(&live, bob, first.message, carrier: first.carrier)
		).apply(onto: live).group
		let id = MLS.PreSharedKeyIdentifier.resumption(
			MLS.ResumptionPSK(
				usage: .application, groupID: live.context.groupID, epoch: 1),
			nonce: Data(repeating: 7, count: alice.provider.hashSize))
		let second = try Fixture.commit(
			first.after, alice, proposals: [.proposal(.preSharedKey(id))],
			framing: .encrypted)
		let validation = try Self.validate(
			&live, bob, second.message, carrier: second.carrier)
		let archive = try Self.archive(validation)
		_ = try Self.pending(validation)

		live.core.retention = .init(resumptionPskDepth: 0)
		let loaded = try Self.load(live, bob, archive, carrier: second.carrier)
		guard case .rejected(let rejection) = loaded else {
			throw Fixture.Failure("not rejected")
		}
		#expect(rejection.reason as? MLS.GroupError == .unresolvedPreSharedKey)
	}

	@Test("a commit archive whose sender is not a member is refused")
	func aCommitArchiveWhoseSenderIsNotAMemberIsRefused() throws {
		let s = try Retry.scenario()
		let saved = try Self.heldArchive(s)
		var content = try Self.content(saved.archive)
		content.content.sender = .member(MLS.LeafIndex(value: 7))
		#expect(throws: MLS.GroupError.blankSenderLeaf) {
			_ = try Self.load(
				saved.bob, s.bob, try Self.archive(of: content),
				carrier: s.commit.carrier)
		}
		content.content.sender = .external(0)
		#expect(throws: MLS.GroupError.unsupportedSender) {
			_ = try Self.load(
				saved.bob, s.bob, try Self.archive(of: content),
				carrier: s.commit.carrier)
		}
	}

	@Test("a commit archive whose sender is a local membership is refused")
	func aCommitArchiveWhoseSenderIsALocalMembershipIsRefused() throws {
		let s = try Retry.scenario()
		let saved = try Self.heldArchive(s)
		#expect(throws: MLS.GroupError.unsupportedSender) {
			_ = try Self.load(
				s.commit.before, s.alice, saved.archive, carrier: s.commit.carrier)
		}
	}

	@Test("altered content fails the signature check")
	func alteredContentFailsTheSignatureCheck() throws {
		let s = try Retry.scenario()
		let saved = try Self.heldArchive(s)
		var content = try Self.content(saved.archive)
		content.content.authenticatedData.append(0x01)
		#expect(throws: MLS.CryptoError.self) {
			_ = try Self.load(
				saved.bob, s.bob, try Self.archive(of: content),
				carrier: s.commit.carrier)
		}
	}

	@Test("a commit from another state of the group fails the signature check")
	func aCommitFromAnotherStateOfTheGroupFailsTheSignatureCheck() throws {
		let s = try Retry.scenario()
		let saved = try Self.heldArchive(s)
		var other = saved.bob
		other.core.context.confirmedTranscriptHash.append(0x01)
		#expect(throws: MLS.CryptoError.self) {
			_ = try Self.load(other, s.bob, saved.archive, carrier: s.commit.carrier)
		}
	}

	@Test("an unknown format is refused")
	func anUnknownFormatIsRefused() throws {
		let s = try Retry.scenario()
		let saved = try Self.heldArchive(s)
		let content = try Self.content(saved.archive)
		#expect(throws: MLS.SnapshotError.unsupportedFormat(0x2_0001)) {
			_ = try Self.load(
				saved.bob, s.bob, try Self.archive(of: content, format: 0x2_0001),
				carrier: s.commit.carrier)
		}
	}

	@Test("each loader refuses the other archives as an unsupported format")
	func eachLoaderRefusesTheOtherArchivesAsAnUnsupportedFormat() throws {
		let s = try Retry.scenario()
		let saved = try Self.heldArchive(s)
		#expect(throws: MLS.SnapshotError.unsupportedFormat(Slim.Group.snapshotFormat)) {
			_ = try Self.load(
				saved.bob, s.bob, try saved.bob.archive(), carrier: s.commit.carrier
			)
		}
		#expect(
			throws: MLS.SnapshotError.unsupportedFormat(
				Slim.HandshakeArchive.currentFormat)
		) {
			_ = try Self.restored(saved.bob, s.bob, from: saved.archive)
		}
	}

	@Test("a saved lifetime check applies on load")
	func aSavedLifetimeCheckAppliesOnLoad() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(
			identity: "carol", lifetime: MLS.Lifetime(notBefore: 0, notAfter: 100))
		let sent = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier,
			framing: .encrypted)
		var live = b
		let archive = try Self.archive(
			try Self.validate(
				&live, bob, sent.message, carrier: sent.carrier,
				lifetimeCheck: .at(unixSeconds: 50)))
		let late = try Self.archive(
			of: try Self.content(archive), lifetimeCheck: .at(unixSeconds: 150))
		guard
			case .rejected = try Self.load(live, bob, late, carrier: sent.carrier)
		else { throw Fixture.Failure("not rejected") }
	}

	@Test("a public-framed commit archive is refused")
	func aPublicFramedCommitArchiveIsRefused() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice, framing: .clear)
		let message = try sent.message.asPublic
		let archive = try Self.archive(
			of: Slim.AuthenticatedContent(
				wireFormat: Slim.Envelope.clear.wireFormat,
				content: message.content,
				auth: message.auth))
		#expect(throws: MLS.GroupError.notADecryptedCommit) {
			_ = try Self.load(b, bob, archive, carrier: sent.carrier)
		}
	}

	@Test("a public commit's validation has no archive")
	func aPublicCommitsValidationHasNoArchive() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice, framing: .clear)
		let pending = try b.validating(
			bob.provider, commit: try sent.message.asPublic, carrier: sent.carrier,
			lifetimeCheck: .unchecked)
		let validation = Slim.CommitValidation.pending(pending)
		#expect(throws: MLS.GroupError.notADecryptedCommit) {
			_ = try validation.archive()
		}
	}

	@Test("the handshake archive format number is pinned")
	func theHandshakeArchiveFormatNumberIsPinned() {
		#expect(Slim.HandshakeArchive.currentFormat == 0x2_0002)
	}

	@Test("a sent commit has no archive")
	func aSentCommitHasNoArchive() throws {
		let (alice, _, a, _) = try Fixture.pair()
		let transition = try a.committing(
			alice.provider, proposals: [], sign: alice.sign,
			randomness: try .generate(alice.provider), lifetimeCheck: .unchecked,
			framing: .encrypted)
		let validation = Slim.CommitValidation.pending(
			transition.takeOutput().takePending())
		#expect(throws: MLS.GroupError.notADecryptedCommit) {
			_ = try validation.archive()
		}
	}
}

extension CommitArchiveTests {
	static func restored(
		_ group: Slim.Group, _ member: Fixture.Member, from archive: SecretArchive
	) throws -> Slim.Group {
		try Slim.Group.restore(
			from: archive, member.provider, leafAuthentication: .standard,
			classifier: .opaque, postCommitCheck: nil)
	}
}
