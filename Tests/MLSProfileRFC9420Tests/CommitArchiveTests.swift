import Foundation
import MLSCodec
import MLSCrypto
import SecretBytes
import Testing

@testable import MLSProfileRFC9420

@Suite("Saving a received commit")
struct CommitArchiveTests {
	typealias Group = MLS.RFC9420.Group
	typealias Retry = CommitRetryTests
	static let provider = Retry.provider

	static func same(_ lhs: SecretArchive, _ rhs: SecretArchive) throws -> Bool {
		let left = try MLS.RFC9420.HandshakeArchive.loaded(lhs)
		let right = try MLS.RFC9420.HandshakeArchive.loaded(rhs)
		return left.content == right.content && left.lifetimeCheck == right.lifetimeCheck
	}

	static func archive(_ validation: borrowing MLS.RFC9420.CommitValidation) throws
		-> SecretArchive
	{
		try #require(try validation.archive())
	}

	static func load(
		_ group: Group, _ archive: SecretArchive,
		store: MLS.RFC9420.ProposalStore = .init(), psk: Retry.Resolver = { _ in nil }
	) throws -> MLS.RFC9420.CommitValidation {
		try group.validating(provider, archived: archive, proposals: store, psk: psk)
	}

	static func restored(_ group: Group) throws -> Group {
		try Group.restore(from: try group.archive(), provider)
	}

	/// The archive of `content` re-encoded, for tests that tamper with it.
	static func archive(
		of content: MLS.RFC9420.AuthenticatedContent, format: UInt64? = nil
	) throws -> SecretArchive {
		try SecretArchive(
			encoding: MLS.GroupEngine.HandshakeArchive(
				format: format ?? MLS.RFC9420.HandshakeArchive.currentFormat,
				content: content.mlsEncoded(), lifetimeCheck: nil))
	}

	static func content(_ archive: SecretArchive) throws -> MLS.RFC9420.AuthenticatedContent {
		try MLS.RFC9420.HandshakeArchive.loaded(archive).content
	}

	/// Bob's held commit, archived with his group saved alongside.
	static func heldArchive(_ s: Retry.Scenario) throws -> (bob: Group, archive: SecretArchive)
	{
		var bob = s.bob
		let validation = try Retry.validate(&bob, s.sent.message)
		return (bob, try archive(validation))
	}

	@Test("a held commit survives a restart and advances the epoch")
	func aHeldCommitSurvivesARestartAndAdvancesTheEpoch() throws {
		let s = try Retry.scenario()
		let saved = try Self.heldArchive(s)
		let restored = try Self.restored(saved.bob)
		let pending = try Retry.pending(
			try Self.load(restored, saved.archive, store: s.storeWithProposal))
		try Retry.expectConverged(try pending.apply(onto: restored).group, s.sent.advanced)
	}

	@Test("a pending commit survives a restart and applies to the same group archive")
	func aPendingCommitSurvivesARestartAndAppliesToTheSameGroupArchive() throws {
		let pair = try ProposalValidationTests.pair()
		let sent = try Retry.send(pair.groupA, as: pair.alice, proposals: [])
		var bob = pair.groupB
		let validation = try Retry.validate(&bob, sent.message)
		let archive = try Self.archive(validation)
		let pending = try Retry.pending(validation)
		_ = try bob.protect(
			Self.provider, applicationData: Data("after".utf8),
			signingKey: pair.bob.signingKey)

		let restored = try Self.restored(bob)
		let loaded = try Retry.pending(try Self.load(restored, archive))
		let original = try pending.apply(onto: bob).group
		let reloaded = try loaded.apply(onto: restored).group
		#expect(try original.makeSnapshot() == reloaded.makeSnapshot())

		var again = restored
		#expect(throws: MLS.GroupError.generationAlreadyConsumed(generation: 0)) {
			_ = try Retry.validate(&again, sent.message)
		}
	}

	@Test("a pending commit applying this member's own Update survives a restart")
	func aPendingCommitApplyingThisMembersOwnUpdateSurvivesARestart() throws {
		let s = try Retry.scenario()
		var bob = s.bob
		let validation = try Retry.validate(
			&bob, s.sent.message, store: s.storeWithProposal)
		let archive = try Self.archive(validation)
		let pending = try Retry.pending(validation)

		let restored = try Self.restored(bob)
		let loaded = try Retry.pending(
			try Self.load(restored, archive, store: s.storeWithProposal))
		let original = try pending.apply(onto: bob).group
		let reloaded = try loaded.apply(onto: restored).group
		#expect(try original.makeSnapshot() == reloaded.makeSnapshot())
		try Retry.expectConverged(reloaded, s.sent.advanced)
	}

	@Test("a pending commit with an external PSK survives a restart")
	func aPendingCommitWithAnExternalPSKSurvivesARestart() throws {
		let pair = try ProposalValidationTests.pair()
		let id = Retry.externalID("saved")
		let resolve = Retry.resolver(id)
		let sent = try Retry.send(
			pair.groupA, as: pair.alice, proposals: [.proposal(.preSharedKey(id))],
			psk: resolve)
		var bob = pair.groupB
		let validation = try Retry.validate(&bob, sent.message, psk: resolve)
		let archive = try Self.archive(validation)
		_ = try Retry.pending(validation)

		let restored = try Self.restored(bob)
		let loaded = try Retry.pending(try Self.load(restored, archive, psk: resolve))
		try Retry.expectConverged(try loaded.apply(onto: restored).group, sent.advanced)
	}

	@Test("an archived commit without its PSK is unresolved and loads again")
	func anArchivedCommitWithoutItsPSKIsUnresolvedAndLoadsAgain() throws {
		let pair = try ProposalValidationTests.pair()
		let id = Retry.externalID("missing")
		let resolve = Retry.resolver(id)
		let sent = try Retry.send(
			pair.groupA, as: pair.alice, proposals: [.proposal(.preSharedKey(id))],
			psk: resolve)
		var bob = pair.groupB
		let validation = try Retry.validate(&bob, sent.message, psk: resolve)
		let archive = try Self.archive(validation)
		_ = try Retry.pending(validation)

		let held = try Retry.held(try Self.load(bob, archive))
		#expect(held.preSharedKeyFailures.map(\.id) == [id])
		let again = try Self.archive(
			MLS.RFC9420.CommitValidation.unresolved(held))
		let pending = try Retry.pending(try Self.load(bob, again, psk: resolve))
		try Retry.expectConverged(try pending.apply(onto: bob).group, sent.advanced)
	}

	@Test("a pending commit removing this member loads with the removal")
	func aPendingCommitRemovingThisMemberLoadsWithTheRemoval() throws {
		let pair = try ProposalValidationTests.pair()
		let bobLeaf = pair.groupB.myLeafIndex
		let sent = try Retry.send(
			pair.groupA, as: pair.alice, proposals: [.proposal(.remove(bobLeaf))])
		var bob = pair.groupB
		let validation = try Retry.validate(&bob, sent.message)
		let archive = try Self.archive(validation)
		_ = try Retry.pending(validation)

		let loaded = try Retry.pending(try Self.load(try Self.restored(bob), archive))
		#expect(
			loaded.effects.events.contains(
				.membershipRemoved(
					leaf: bobLeaf, committer: pair.groupA.myLeafIndex)))
	}

	@Test("a pending commit loads after an added KeyPackage expires")
	func aPendingCommitLoadsAfterAnAddedKeyPackageExpires() throws {
		let carol = try SelfInteropTests.member(
			"carol-expiring", lifetime: .init(notBefore: 0, notAfter: 100))
		let pair = try ProposalValidationTests.pair()
		let sent = try Retry.send(
			pair.groupA, as: pair.alice, proposals: [.proposal(.add(carol.keyPackage))])
		var bob = pair.groupB
		let validation = try Retry.validate(
			&bob, sent.message, lifetimeCheck: .at(unixSeconds: 50))
		let archive = try Self.archive(validation)
		_ = try Retry.pending(validation)
		#expect(
			try MLS.RFC9420.HandshakeArchive.loaded(archive).lifetimeCheck
				== .at(unixSeconds: 50))
		_ = try Retry.pending(try Self.load(try Self.restored(bob), archive))
	}

	@Test("a held commit saves the lifetime check it was validated under")
	func aHeldCommitSavesTheLifetimeCheckItWasValidatedUnder() throws {
		let s = try Retry.scenario()
		var bob = s.bob
		let validation = try Retry.validate(
			&bob, s.sent.message, lifetimeCheck: .at(unixSeconds: 200))
		#expect(
			try MLS.RFC9420.HandshakeArchive.loaded(Self.archive(validation))
				.lifetimeCheck
				== .at(unixSeconds: 200))
	}

	@Test("a saved lifetime check applies on load")
	func aSavedLifetimeCheckAppliesOnLoad() throws {
		let carol = try SelfInteropTests.member(
			"carol-expiring", lifetime: .init(notBefore: 0, notAfter: 100))
		let s = try Retry.scenario(extra: [.proposal(.add(carol.keyPackage))])
		var bob = s.bob
		let archive = try Self.archive(
			try Retry.validate(
				&bob, s.sent.message, lifetimeCheck: .at(unixSeconds: 200)))
		let rejection = try Retry.rejection(
			try Self.load(bob, archive, store: s.storeWithProposal))
		#expect(rejection.reason as? MLS.GroupError == .leafNodeLifetimeOutOfRange)
	}

	@Test("a commit archive for another group is refused")
	func aCommitArchiveForAnotherGroupIsRefused() throws {
		let s = try Retry.scenario()
		let saved = try Self.heldArchive(s)
		var content = try Self.content(saved.archive)
		content.content.groupID.append(0x01)
		#expect(throws: MLS.GroupError.wrongGroup) {
			_ = try Self.load(saved.bob, try Self.archive(of: content))
		}
	}

	@Test("a commit archive is refused once another commit has applied")
	func aCommitArchiveIsRefusedOnceAnotherCommitHasApplied() throws {
		let s = try Retry.scenario()
		let saved = try Self.heldArchive(s)
		let competitor = try Retry.send(s.sent.adopted, as: s.pair.alice, proposals: [])
		var bob = saved.bob
		bob = try Retry.pending(try Retry.validate(&bob, competitor.message)).apply(
			onto: bob
		)
		.group
		#expect(throws: MLS.GroupError.wrongEpoch(expected: bob.context.epoch, actual: 1)) {
			_ = try Self.load(bob, saved.archive)
		}
	}

	@Test("a rejected commit has no archive")
	func aRejectedCommitHasNoArchive() throws {
		let s = try Retry.scenario()
		var bob = s.bob
		var store = MLS.RFC9420.ProposalStore()
		try store.insertMigratedOwnUpdate(
			s.ref,
			MLS.RFC9420.StoredProposal(
				proposal: try #require(s.bobsProposal.proposal),
				sender: s.bobsProposal.sender, epoch: s.bobsProposal.epoch + 7,
				groupID: s.bobsProposal.groupID))
		let validation = try Retry.validate(&bob, s.sent.message, store: store)
		#expect(try validation.archive() == nil)
		_ = try Retry.rejection(validation)
	}

	@Test("archiving a loaded pending or unresolved commit gives the same bytes")
	func archivingALoadedPendingOrUnresolvedCommitGivesTheSameBytes() throws {
		let s = try Retry.scenario()
		var bob = s.bob
		let held = try Retry.validate(&bob, s.sent.message)
		let heldArchive = try Self.archive(held)
		let loadedHeld = try Self.load(bob, heldArchive)
		#expect(try Self.same(Self.archive(loadedHeld), heldArchive))

		let pending = try Self.load(bob, heldArchive, store: s.storeWithProposal)
		let pendingArchive = try Self.archive(pending)
		#expect(try Self.same(pendingArchive, heldArchive))
	}

	@Test("lowering retention before loading a resumption PSK commit rejects it")
	func loweringRetentionBeforeLoadingAResumptionPSKCommitRejectsIt() throws {
		let pair = try ProposalValidationTests.pair()
		let first = try Retry.send(pair.groupA, as: pair.alice, proposals: [])
		var bob = pair.groupB
		bob = try Retry.pending(try Retry.validate(&bob, first.message)).apply(onto: bob)
			.group
		let id = MLS.RFC9420.PreSharedKeyIdentifier.resumption(
			MLS.ResumptionPSK(
				usage: .application, groupID: bob.context.groupID, epoch: 1),
			nonce: Self.provider.randomBytes(Self.provider.hashSize))
		let second = try Retry.send(
			first.advanced, as: pair.alice, proposals: [.proposal(.preSharedKey(id))])
		let validation = try Retry.validate(&bob, second.message)
		let archive = try Self.archive(validation)
		_ = try Retry.pending(validation)

		bob.retention = .init(resumptionPskDepth: 0)
		let rejection = try Retry.rejection(try Self.load(bob, archive))
		#expect(rejection.reason as? MLS.GroupError == .unresolvedPreSharedKey)
	}

	@Test("a commit archive whose sender is not a member is refused")
	func aCommitArchiveWhoseSenderIsNotAMemberIsRefused() throws {
		let s = try Retry.scenario()
		let saved = try Self.heldArchive(s)
		var content = try Self.content(saved.archive)
		content.content.sender = .member(MLS.LeafIndex(value: 7))
		#expect(throws: MLS.GroupError.blankSenderLeaf) {
			_ = try Self.load(saved.bob, try Self.archive(of: content))
		}
		content.content.sender = .external(0)
		#expect(throws: MLS.GroupError.unsupportedSender) {
			_ = try Self.load(saved.bob, try Self.archive(of: content))
		}
	}

	@Test("a commit archive whose sender is a local membership is refused")
	func aCommitArchiveWhoseSenderIsALocalMembershipIsRefused() throws {
		let s = try Retry.scenario()
		let saved = try Self.heldArchive(s)
		#expect(throws: MLS.GroupError.unsupportedSender) {
			_ = try Self.load(s.sent.adopted, saved.archive)
		}
	}

	@Test("altered content fails the signature check")
	func alteredContentFailsTheSignatureCheck() throws {
		let s = try Retry.scenario()
		let saved = try Self.heldArchive(s)
		var content = try Self.content(saved.archive)
		content.content.authenticatedData.append(0x01)
		#expect(throws: MLS.CryptoError.self) {
			_ = try Self.load(saved.bob, try Self.archive(of: content))
		}
	}

	@Test("a commit from another state of the group fails the signature check")
	func aCommitFromAnotherStateOfTheGroupFailsTheSignatureCheck() throws {
		let s = try Retry.scenario()
		let saved = try Self.heldArchive(s)
		var other = saved.bob
		other.context.confirmedTranscriptHash.append(0x01)
		#expect(throws: MLS.CryptoError.self) {
			_ = try Self.load(other, saved.archive)
		}
	}

	@Test("an unknown format is refused")
	func anUnknownFormatIsRefused() throws {
		let s = try Retry.scenario()
		let saved = try Self.heldArchive(s)
		let content = try Self.content(saved.archive)
		#expect(throws: MLS.SnapshotError.unsupportedFormat(0x2_0002)) {
			_ = try Self.load(
				saved.bob, try Self.archive(of: content, format: 0x2_0002))
		}
	}

	@Test("each loader refuses the other archives as an unsupported format")
	func eachLoaderRefusesTheOtherArchivesAsAnUnsupportedFormat() throws {
		let s = try Retry.scenario()
		let saved = try Self.heldArchive(s)
		#expect(throws: MLS.SnapshotError.unsupportedFormat(2)) {
			_ = try Self.load(saved.bob, try saved.bob.archive())
		}
		#expect(
			throws: MLS.SnapshotError.unsupportedFormat(
				MLS.RFC9420.HandshakeArchive.currentFormat)
		) {
			_ = try Group.restore(from: saved.archive, Self.provider)
		}
	}

	@Test("a pending commit survives a restart in a group with two local memberships")
	func aPendingCommitSurvivesARestartInAGroupWithTwoLocalMemberships() throws {
		var t = try PerMembershipReceiveTests.trio()
		let bobLeaf = t.multi.memberships[1].leafIndex
		let proposed = try t.multi.proposingUpdate(
			as: bobLeaf, Self.provider, signingKey: t.bob.signingKey)
		guard case .privateMessage(let framed) = proposed.message else {
			throw Retry.Shape.unexpected
		}
		var store = MLS.RFC9420.ProposalStore()
		try store.insert(
			try t.carolView.verify(Self.provider, decryptingProposal: framed),
			Self.provider)
		let sent = try Retry.send(
			t.carolView, as: t.carol, proposals: [.reference(proposed.ref)],
			store: store)

		var ownStore = MLS.RFC9420.ProposalStore()
		try ownStore.insert(proposed.verified, Self.provider)
		var multi = t.multi
		let validation = try Retry.validate(&multi, sent.message, store: ownStore)
		let archive = try Self.archive(validation)
		let pending = try Retry.pending(validation)

		let restored = try Self.restored(multi)
		let loaded = try Retry.pending(try Self.load(restored, archive, store: ownStore))
		let original = try pending.apply(onto: multi).group
		let reloaded = try loaded.apply(onto: restored).group
		#expect(try original.makeSnapshot() == reloaded.makeSnapshot())
	}

	@Test("a public-framed commit archive is refused")
	func aPublicFramedCommitArchiveIsRefused() throws {
		let pair = try ProposalValidationTests.pair()
		let transition = try pair.groupA.committing(
			Self.provider, proposals: [], signingKey: pair.alice.signingKey,
			randomness: .generate(Self.provider), lifetimeCheck: .unchecked,
			framing: .publicMessage)
		guard case .publicMessage(let message) = transition.output.message else {
			throw Retry.Shape.unexpected
		}
		let archive = try Self.archive(
			of: MLS.RFC9420.AuthenticatedContent(
				wireFormat: .publicMessage, content: message.content,
				auth: message.auth))
		#expect(throws: MLS.GroupError.notADecryptedCommit) {
			_ = try Self.load(pair.groupB, archive)
		}
	}

	@Test("the handshake archive format number is pinned")
	func theHandshakeArchiveFormatNumberIsPinned() {
		#expect(MLS.RFC9420.HandshakeArchive.currentFormat == 0x2_0001)
	}

	@Test("a sent commit has no archive")
	func aSentCommitHasNoArchive() throws {
		let pair = try ProposalValidationTests.pair()
		let pending = try pair.groupA.committing(
			Self.provider, proposals: [], signingKey: pair.alice.signingKey,
			randomness: .generate(Self.provider), lifetimeCheck: .unchecked
		).takeOutput().takePending()
		let validation = MLS.RFC9420.CommitValidation.pending(pending)
		#expect(throws: MLS.GroupError.notADecryptedCommit) {
			_ = try validation.archive()
		}
	}
}
