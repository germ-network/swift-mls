import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import SecretBytes
import Testing

@testable import MLSProfileSlim

@Suite("Retrying a commit that failed locally")
struct CommitRetryTests {
	typealias Slim = MLS.Slim
	typealias Resolver = (MLS.PreSharedKeyIdentifier) throws -> SecretBytes?

	struct Locked: Error, Equatable {}

	static func externalID(_ name: String, _ member: Fixture.Member)
		-> MLS.PreSharedKeyIdentifier
	{
		.external(
			pskID: Data(name.utf8),
			nonce: Data(repeating: 7, count: member.provider.hashSize))
	}

	static func secret(_ tag: UInt8, _ member: Fixture.Member) throws -> SecretBytes {
		try SecretBytes(bytes: Data(repeating: tag, count: member.provider.hashSize))
	}

	static func resolver(
		_ ids: [MLS.PreSharedKeyIdentifier], _ member: Fixture.Member, _ tag: UInt8 = 0x42
	) -> Resolver {
		{ asked in
			guard ids.contains(asked) else { return nil }
			return try secret(tag, member)
		}
	}

	/// Alice commits Bob's private Update by reference, plus `extra`, privately.
	struct Scenario {
		let alice: Fixture.Member
		let bob: Fixture.Member
		let bobGroup: Slim.Group
		let proposed: Slim.SentProposal
		let commit: Fixture.Sent
		var ref: MLS.HashReference { proposed.verified.ref }
	}

	static func scenario(
		extra: [Slim.ProposalOrRef] = [], carrier: Slim.LargeObjectCarrier = .init(),
		psk: Resolver = { _ in nil }
	) throws -> Scenario {
		let (alice, bob, a, b) = try Fixture.pair()
		let keys = try bob.provider.hpkeGenerateKeyPair()
		let transition = try b.proposingUpdate(
			bob.provider, encryptionKey: keys, sign: bob.sign, framing: .encrypted)
		let proposed = transition.output
		var aliceReceiving = a
		guard
			case .verified(let seen) = try aliceReceiving.verify(
				alice.provider, decryptingProposal: try proposed.message.asPrivate,
				carrier: proposed.carrier)
		else { throw Fixture.Failure("proposal not verified") }
		let commit = try Fixture.commit(
			aliceReceiving, alice, proposals: [.reference(seen.ref)] + extra,
			verifiedProposals: [seen], carrier: carrier, framing: .encrypted, psk: psk)
		return Scenario(
			alice: alice, bob: bob, bobGroup: transition.group, proposed: proposed,
			commit: commit)
	}

	static func receive(
		_ s: Scenario, _ group: Slim.Group, carrier: Slim.LargeObjectCarrier? = nil,
		verified: [Slim.VerifiedProposal] = [], psk: Resolver = { _ in nil },
		lifetimeCheck: MLS.LifetimeCheck = .unchecked
	) throws -> Fixture.Received {
		try Fixture.receive(
			group, s.bob, s.commit.message, carrier: carrier ?? s.commit.carrier,
			verifiedProposals: verified, psk: psk, lifetimeCheck: lifetimeCheck)
	}

	static func retry(
		_ s: Scenario, _ group: Slim.Group, _ held: Slim.UnresolvedMessage,
		carrier: Slim.LargeObjectCarrier? = nil, verified: [Slim.VerifiedProposal] = [],
		psk: Resolver = { _ in nil }
	) throws -> Fixture.Received {
		try Fixture.outcome(
			try group.validating(
				s.bob.provider, held: held, carrier: carrier ?? s.commit.carrier,
				verifiedProposals: verified, psk: psk), group)
	}

	static func held(_ received: Fixture.Received) throws -> Slim.UnresolvedMessage {
		guard let held = received.unresolved else {
			throw Fixture.Failure("not held: \(received.result)")
		}
		return held
	}

	@Test("a commit removing this member with an unavailable PSK is pending with the removal")
	func aCommitRemovingThisMemberWithAnUnavailablePSKIsPendingWithTheRemoval() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let id = Self.externalID("removal", alice)
		let sent = try Fixture.commit(
			a, alice,
			proposals: [
				.proposal(.preSharedKey(id)),
				.proposal(.remove(MLS.LeafIndex(value: 1))),
			], framing: .encrypted, psk: Self.resolver([id], alice))
		let received = try Fixture.receive(b, bob, sent)
		guard case .applied(let effects) = received.result else {
			throw Fixture.Failure("not applied: \(received.result)")
		}
		#expect(
			effects.events.contains(
				.membershipRemoved(
					leaf: MLS.LeafIndex(value: 1),
					committer: MLS.LeafIndex(value: 0))))
	}

	@Test("a path that fails at the decap is held before any PSK is asked for")
	func aPathThatFailsAtTheDecapIsHeldBeforeAnyPSKIsAskedFor() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let id = Self.externalID("late", alice)
		let sent = try Fixture.commit(
			a, alice, proposals: [.proposal(.preSharedKey(id))], path: true,
			framing: .encrypted, psk: Self.resolver([id], alice))
		var withoutCiphertexts = sent.carrier
		withoutCiphertexts.hpkeCiphertexts = []
		var asked: [MLS.PreSharedKeyIdentifier] = []
		let received = try Fixture.receive(
			b, bob, sent.message, carrier: withoutCiphertexts,
			psk: {
				asked.append($0)
				return nil
			})
		let held = try Self.held(received)
		#expect(!held.missing.isEmpty)
		#expect(held.preSharedKeyFailures.isEmpty)
		#expect(asked.isEmpty)
	}

	@Test("two unavailable PSKs are both listed")
	func twoUnavailablePSKsAreBothListed() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let first = Self.externalID("first", alice)
		let second = Self.externalID("second", alice)
		let resolve = Self.resolver([first, second], alice)
		let sent = try Fixture.commit(
			a, alice,
			proposals: [
				.proposal(.preSharedKey(first)), .proposal(.preSharedKey(second)),
			],
			path: false, framing: .encrypted, psk: resolve)
		let received = try Fixture.receive(b, bob, sent)
		let held = try Self.held(received)
		#expect(held.preSharedKeyFailures.map(\.id) == [first, second])
		#expect(held.preSharedKeyFailures.allSatisfy { $0.error == nil })
		#expect(held.missing.isEmpty)
		#expect(held.missingProposals.isEmpty)
		let retried = try Fixture.outcome(
			try received.group.validating(
				bob.provider, held: held, carrier: sent.carrier, psk: resolve),
			received.group)
		#expect(try retried.applied.context == sent.after.context)
	}

	@Test("a commit naming one missing and one stale proposal is rejected")
	func aCommitNamingOneMissingAndOneStaleProposalIsRejected() throws {
		let s = try Self.scenario()
		let verified = s.proposed.verified
		let stale = Slim.VerifiedProposal(
			sender: verified.sender, epoch: verified.epoch + 7,
			groupID: verified.groupID,
			proposal: verified.proposal, ref: verified.ref, resolved: verified.resolved,
			content: verified.content)
		let unknown = MLS.HashReference(
			Data(repeating: 3, count: s.alice.provider.hashSize))
		let forged = try Fixture.privateForgery(
			try Fixture.commit(s.commit.before, s.alice), s.alice
		) {
			var commit = $0.commit
			commit.proposals = [.reference(unknown), .reference(verified.ref)]
			$0.commit = commit
		}
		let received = try Fixture.receive(
			s.bobGroup, s.bob, forged.message, carrier: forged.carrier,
			verifiedProposals: [stale])
		#expect(
			received.rejection as? MLS.GroupError
				== .referencedProposalWrongEpoch(
					expected: s.bobGroup.epoch, actual: s.bobGroup.epoch + 7))
	}

	@Test("a commit held with a lifetime check validates after an added KeyPackage expires")
	func aCommitHeldWithALifetimeCheckValidatesAfterAnAddedKeyPackageExpires() throws {
		let carol = try Fixture.member(
			identity: "carol", lifetime: MLS.Lifetime(notBefore: 0, notAfter: 100))
		let add = [Fixture.add(carol)]

		let inTime = try Self.scenario(extra: add, carrier: carol.carrier)
		let first = try Self.receive(
			inTime, inTime.bobGroup, lifetimeCheck: .at(unixSeconds: 50))
		let held = try Self.held(first)
		let retried = try Self.retry(
			inTime, first.group, held, verified: [inTime.proposed.verified])
		#expect(try retried.applied.context == inTime.commit.after.context)

		let late = try Self.scenario(extra: add, carrier: carol.carrier)
		let lateFirst = try Self.receive(
			late, late.bobGroup, lifetimeCheck: .at(unixSeconds: 200))
		let lateHeld = try Self.held(lateFirst)
		let lateRetried = try Self.retry(
			late, lateFirst.group, lateHeld, verified: [late.proposed.verified])
		#expect(lateRetried.rejection != nil)

		let objects = try Self.scenario(extra: add, carrier: carol.carrier)
		let objectsFirst = try Self.receive(
			objects, objects.bobGroup, carrier: .init(),
			verified: [objects.proposed.verified], lifetimeCheck: .at(unixSeconds: 200))
		let objectsHeld = try Self.held(objectsFirst)
		#expect(objectsHeld.missingProposals.isEmpty)
		let objectsRetried = try Self.retry(
			objects, objectsFirst.group, objectsHeld,
			verified: [objects.proposed.verified])
		#expect(objectsRetried.rejection != nil)
	}

	@Test("a commit whose proposal is missing names it and processes once it arrives")
	func aCommitWhoseProposalIsMissingNamesItAndProcessesOnceItArrives() throws {
		let s = try Self.scenario()
		let first = try Self.receive(s, s.bobGroup)
		let held = try Self.held(first)
		#expect(held.missingProposals == [s.ref])
		#expect(held.missing.isEmpty)
		#expect(held.preSharedKeyFailures.isEmpty)
		#expect(held.sender == MLS.LeafIndex(value: 0))
		let retried = try Self.retry(s, first.group, held, verified: [s.proposed.verified])
		#expect(try retried.applied.context == s.commit.after.context)
	}

	@Test("a commit whose psk closure throws carries the error and processes on retry")
	func aCommitWhosePskClosureThrowsCarriesTheErrorAndProcessesOnRetry() throws {
		let alice = try Fixture.member()
		let id = Self.externalID("locked", alice)
		let s = try Self.scenario(
			extra: [.proposal(.preSharedKey(id))], psk: Self.resolver([id], alice))
		let first = try Self.receive(
			s, s.bobGroup, verified: [s.proposed.verified], psk: { _ in throw Locked() }
		)
		let held = try Self.held(first)
		#expect(held.preSharedKeyFailures.map(\.id) == [id])
		#expect(held.preSharedKeyFailures.first?.error as? Locked == Locked())
		let retried = try Self.retry(
			s, first.group, held, verified: [s.proposed.verified],
			psk: Self.resolver([id], alice))
		#expect(try retried.applied.context == s.commit.after.context)
	}

	@Test("a commit whose psk closure returns nil is held and processes on retry")
	func aCommitWhosePskClosureReturnsNilIsHeldAndProcessesOnRetry() throws {
		let alice = try Fixture.member()
		let id = Self.externalID("absent", alice)
		let s = try Self.scenario(
			extra: [.proposal(.preSharedKey(id))], psk: Self.resolver([id], alice))
		let first = try Self.receive(s, s.bobGroup, verified: [s.proposed.verified])
		let held = try Self.held(first)
		#expect(held.preSharedKeyFailures.map(\.id) == [id])
		#expect(held.preSharedKeyFailures.first?.error == nil)
		let retried = try Self.retry(
			s, first.group, held, verified: [s.proposed.verified],
			psk: Self.resolver([id], alice))
		#expect(try retried.applied.context == s.commit.after.context)
	}

	@Test("the original message is refused before and after the retry")
	func theOriginalMessageIsRefusedBeforeAndAfterTheRetry() throws {
		let s = try Self.scenario()
		let consumed = MLS.GroupError.generationAlreadyConsumed(generation: 0)
		let first = try Self.receive(s, s.bobGroup)
		let held = try Self.held(first)
		#expect(throws: consumed) { _ = try Self.receive(s, first.group) }
		let retried = try Self.retry(s, first.group, held, verified: [s.proposed.verified])
		#expect(throws: consumed) { _ = try Self.receive(s, first.group) }
		let applied = try retried.applied
		#expect(throws: MLS.GroupError.wrongEpoch(expected: applied.epoch, actual: 1)) {
			_ = try Self.receive(s, applied)
		}
	}

	@Test("a held commit with a wrong confirmation tag is rejected on retry")
	func aHeldCommitWithAWrongConfirmationTagIsRejectedOnRetry() throws {
		let alice = try Fixture.member()
		let id = Self.externalID("diverged", alice)
		let s = try Self.scenario(
			extra: [.proposal(.preSharedKey(id))], psk: Self.resolver([id], alice, 0x01)
		)
		let first = try Self.receive(s, s.bobGroup)
		let held = try Self.held(first)
		let retried = try Self.retry(
			s, first.group, held, verified: [s.proposed.verified],
			psk: Self.resolver([id], alice, 0x02))
		#expect(retried.rejection as? MLS.GroupError == .confirmationTagMismatch)
	}

	@Test("a commit naming a stale proposal is rejected")
	func aCommitNamingAStaleProposalIsRejected() throws {
		let s = try Self.scenario()
		let verified = s.proposed.verified
		let stale = Slim.VerifiedProposal(
			sender: verified.sender, epoch: verified.epoch + 7,
			groupID: verified.groupID,
			proposal: verified.proposal, ref: verified.ref, resolved: verified.resolved,
			content: verified.content)
		let received = try Self.receive(s, s.bobGroup, verified: [stale])
		#expect(
			received.rejection as? MLS.GroupError
				== .referencedProposalWrongEpoch(
					expected: s.bobGroup.epoch, actual: s.bobGroup.epoch + 7))
	}

	@Test("a commit with an unretained resumption PSK is rejected")
	func aCommitWithAnUnretainedResumptionPSKIsRejected() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let id = MLS.PreSharedKeyIdentifier.resumption(
			MLS.ResumptionPSK(
				usage: .application, groupID: a.context.groupID, epoch: 0),
			nonce: Data(repeating: 7, count: alice.provider.hashSize))
		let sent = try Fixture.commit(
			a, alice, proposals: [.proposal(.preSharedKey(id))], framing: .encrypted)
		var asked = 0
		let received = try Fixture.receive(
			b, bob, sent.message, carrier: sent.carrier,
			psk: { _ in
				asked += 1
				return nil
			})
		#expect(received.rejection as? MLS.GroupError == .unresolvedPreSharedKey)
		#expect(asked == 0)
	}

	@Test("a commit with an invalid proposal list and an unavailable PSK is rejected")
	func aCommitWithAnInvalidProposalListAndAnUnavailablePSKIsRejected() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(
			identity: "carol", lifetime: MLS.Lifetime(notBefore: 0, notAfter: 100))
		let id = Self.externalID("ignored", alice)
		let sent = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol), .proposal(.preSharedKey(id))],
			carrier: carol.carrier, framing: .encrypted, psk: Self.resolver([id], alice)
		)
		var asked = 0
		let received = try Fixture.receive(
			b, bob, sent.message, carrier: sent.carrier,
			psk: { _ in
				asked += 1
				return nil
			}, lifetimeCheck: .at(unixSeconds: 200))
		#expect(received.rejection != nil)
		#expect(received.rejection as? MLS.GroupError != .unresolvedPreSharedKey)
		#expect(asked == 0)
	}

	@Test("a retry after another commit applied throws wrongEpoch")
	func aRetryAfterAnotherCommitAppliedThrowsWrongEpoch() throws {
		let s = try Self.scenario()
		let first = try Self.receive(s, s.bobGroup)
		let held = try Self.held(first)
		let competitor = try Fixture.commit(s.commit.before, s.alice, framing: .encrypted)
		let moved = try Fixture.receive(first.group, s.bob, competitor).applied
		#expect(
			throws: MLS.GroupError.wrongEpoch(expected: moved.epoch, actual: held.epoch)
		) {
			_ = try Self.retry(s, moved, held, verified: [s.proposed.verified])
		}
	}

	@Test("a retry on another state of the same epoch throws staleBase")
	func aRetryOnAnotherStateOfTheSameEpochThrowsStaleBase() throws {
		let s = try Self.scenario()
		let first = try Self.receive(s, s.bobGroup)
		let held = try Self.held(first)
		var other = first.group
		other.core.context.confirmedTranscriptHash.append(0x01)
		#expect(throws: MLS.GroupError.staleBase) {
			_ = try Self.retry(s, other, held, verified: [s.proposed.verified])
		}
	}

	@Test("a retry that is still missing something is held again")
	func aRetryThatIsStillMissingSomethingIsHeldAgain() throws {
		let alice = try Fixture.member()
		let id = Self.externalID("later", alice)
		let s = try Self.scenario(
			extra: [.proposal(.preSharedKey(id))], psk: Self.resolver([id], alice))
		let first = try Self.receive(s, s.bobGroup)
		let held = try Self.held(first)
		#expect(held.missingProposals == [s.ref])
		let second = try Self.retry(s, first.group, held, verified: [s.proposed.verified])
		let heldAgain = try Self.held(second)
		#expect(heldAgain.missingProposals.isEmpty)
		#expect(heldAgain.preSharedKeyFailures.map(\.id) == [id])
		let third = try Self.retry(
			s, first.group, heldAgain, verified: [s.proposed.verified],
			psk: Self.resolver([id], alice))
		#expect(try third.applied.context == s.commit.after.context)
	}

	@Test("missing objects and a missing proposal are listed together")
	func missingObjectsAndAMissingProposalAreListedTogether() throws {
		let carol = try Fixture.member(identity: "carol")
		let carolLeaf = carol.keyPackage.leafNode
		let carolRefs: Set<Slim.ReferenceID> = [
			Slim.ReferenceID(carolLeaf.signatureKeyRef),
			Slim.ReferenceID(carolLeaf.credentialRef),
			Slim.ReferenceID(carolLeaf.signatureRef),
		]
		let s = try Self.scenario(extra: [Fixture.add(carol)], carrier: carol.carrier)
		let first = try Self.receive(s, s.bobGroup, carrier: .init())
		let held = try Self.held(first)
		#expect(held.missingProposals == [s.ref])
		let withProposal = try Self.held(
			try Self.receive(
				s, s.bobGroup, carrier: .init(), verified: [s.proposed.verified]))
		#expect(!held.missing.isEmpty)
		#expect(held.missing == withProposal.missing)
		#expect(held.missing.isSuperset(of: carolRefs))
		let retried = try Self.retry(s, first.group, held, verified: [s.proposed.verified])
		#expect(try retried.applied.context == s.commit.after.context)
	}

	@Test("a public commit whose psk closure throws rethrows it")
	func aPublicCommitWhosePskClosureThrowsRethrowsIt() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let id = Self.externalID("locked", alice)
		let sent = try Fixture.commit(
			a, alice, proposals: [.proposal(.preSharedKey(id))], path: false,
			psk: Self.resolver([id], alice))
		#expect(throws: Locked()) {
			try Fixture.receive(
				b, bob, sent.message, carrier: sent.carrier,
				psk: { _ in throw Locked() })
		}
	}

	@Test(
		"a public commit with missing objects and an unknown proposal throws unknownProposalReference"
	)
	func aPublicCommitWithMissingObjectsAndAnUnknownProposalThrowsUnknownProposalReference()
		throws
	{
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(identity: "carol")
		let unknown = MLS.HashReference(Data(repeating: 3, count: alice.provider.hashSize))
		let forged = try Fixture.publicForgery(try Fixture.commit(a, alice), alice) {
			var commit = $0.commit
			commit.proposals = [Fixture.add(carol), .reference(unknown)]
			$0.commit = commit
		}
		#expect(throws: MLS.GroupError.unknownProposalReference) {
			try Fixture.receive(b, bob, forged.message, carrier: .init())
		}
	}

	@Test("a retry on another group at the same epoch throws wrongGroup")
	func aRetryOnAnotherGroupAtTheSameEpochThrowsWrongGroup() throws {
		let s = try Self.scenario()
		let first = try Self.receive(s, s.bobGroup)
		let held = try Self.held(first)
		var other = first.group
		other.core.context.groupID.append(0x01)
		#expect(throws: MLS.GroupError.wrongGroup) {
			_ = try Self.retry(s, other, held, verified: [s.proposed.verified])
		}
	}
}
