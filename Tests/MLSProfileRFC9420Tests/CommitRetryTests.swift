import Foundation
import MLSCodec
import MLSCrypto
import SecretBytes
import Testing

@testable import MLSProfileRFC9420

@Suite("Retrying a commit that failed locally")
struct CommitRetryTests {
	typealias Group = MLS.RFC9420.Group
	typealias PskID = MLS.RFC9420.PreSharedKeyIdentifier
	typealias Resolver = (PskID) throws -> SecretBytes?

	static let provider = ConstructedRejectionTests.provider

	struct Locked: Error, Equatable {}
	enum Shape: Error { case unexpected }

	static func externalID(_ name: String) -> PskID {
		.external(pskID: Data(name.utf8), nonce: provider.randomBytes(provider.hashSize))
	}

	static func secret(_ tag: UInt8) throws -> SecretBytes {
		try SecretBytes(bytes: Data(repeating: tag, count: provider.hashSize))
	}

	/// Answers `id` with `tag`-filled bytes, and nothing else.
	static func resolver(_ id: PskID, _ tag: UInt8 = 0x42) -> Resolver {
		{ asked in
			guard asked == id else { return nil }
			return try secret(tag)
		}
	}

	struct Sent {
		var message: MLS.RFC9420.PrivateMessage
		/// The committer after sealing, at the base epoch.
		var adopted: Group
		/// The committer after applying its own commit.
		var advanced: Group
	}

	static func send(
		_ committer: Group, as member: SelfInteropTests.Member,
		proposals: [MLS.RFC9420.ProposalOrRef],
		store: MLS.RFC9420.ProposalStore = .init(),
		psk: Resolver = { _ in nil }, lifetimeCheck: MLS.RFC9420.LifetimeCheck = .unchecked
	) throws -> Sent {
		let transition = try committer.committing(
			provider, proposals: proposals, proposalStore: store,
			signingKey: member.signingKey, randomness: .generate(provider),
			lifetimeCheck: lifetimeCheck, framing: .privateMessage, psk: psk)
		let adopted = transition.group
		let sent = transition.takeOutput()
		guard case .privateMessage(let message) = sent.message else {
			throw Shape.unexpected
		}
		let advanced = try sent.takePending().apply(onto: adopted).group
		return Sent(message: message, adopted: adopted, advanced: advanced)
	}

	struct Scenario {
		var pair: ProposalValidationTests.Pair
		/// Bob after sending his proposal.
		var bob: Group
		var sent: Sent
		var ref: MLS.HashReference
		var bobsProposal: MLS.RFC9420.VerifiedProposal
		var storeWithProposal: MLS.RFC9420.ProposalStore {
			var store = MLS.RFC9420.ProposalStore()
			_ = try? store.insert(bobsProposal, CommitRetryTests.provider)
			return store
		}
	}

	/// Alice commits Bob's private Update by reference, plus `extra`.
	static func scenario(
		extra: [MLS.RFC9420.ProposalOrRef] = [], psk: Resolver = { _ in nil },
		lifetimeCheck: MLS.RFC9420.LifetimeCheck = .unchecked
	) throws -> Scenario {
		let pair = try ProposalValidationTests.pair()
		var alice = pair.groupA
		var bob = pair.groupB
		let proposed = try bob.proposeUpdate(provider, signingKey: pair.bob.signingKey)
		guard case .privateMessage(let framed) = proposed.message else {
			throw Shape.unexpected
		}
		var store = MLS.RFC9420.ProposalStore()
		try store.insert(try alice.verify(provider, decryptingProposal: framed), provider)
		let sent = try send(
			alice, as: pair.alice, proposals: [.reference(proposed.ref)] + extra,
			store: store, psk: psk, lifetimeCheck: lifetimeCheck)
		return Scenario(
			pair: pair, bob: bob, sent: sent, ref: proposed.ref,
			bobsProposal: proposed.verified)
	}

	static func validate(
		_ group: inout Group, _ message: MLS.RFC9420.PrivateMessage,
		store: MLS.RFC9420.ProposalStore = .init(), psk: Resolver = { _ in nil },
		lifetimeCheck: MLS.RFC9420.LifetimeCheck = .unchecked
	) throws -> MLS.RFC9420.CommitValidation {
		try group.validate(
			provider, decryptingCommit: message, proposals: store, psk: psk,
			lifetimeCheck: lifetimeCheck)
	}

	static func held(_ validation: consuming MLS.RFC9420.CommitValidation) throws
		-> MLS.RFC9420.UnresolvedCommit
	{
		switch consume validation {
		case .unresolved(let held): return held
		case .pending: throw Shape.unexpected
		case .rejected: throw Shape.unexpected
		}
	}

	static func pending(_ validation: consuming MLS.RFC9420.CommitValidation) throws
		-> MLS.RFC9420.PendingCommit
	{
		switch consume validation {
		case .pending(let pending): return pending
		case .unresolved: throw Shape.unexpected
		case .rejected: throw Shape.unexpected
		}
	}

	static func rejection(_ validation: consuming MLS.RFC9420.CommitValidation) throws
		-> MLS.CommitRejection
	{
		switch consume validation {
		case .rejected(let rejection): return rejection
		case .unresolved: throw Shape.unexpected
		case .pending: throw Shape.unexpected
		}
	}

	static func retry(
		_ group: Group, _ held: MLS.RFC9420.UnresolvedCommit,
		store: MLS.RFC9420.ProposalStore = .init(), psk: Resolver = { _ in nil }
	) throws -> MLS.RFC9420.CommitValidation {
		try group.validating(provider, held: held, proposals: store, psk: psk)
	}

	static func exported(_ group: Group) throws -> SecretBytes {
		try group.exportSecret(provider, label: "retry", context: Data(), length: 32)
	}

	static func expectConverged(_ lhs: Group, _ rhs: Group) throws {
		#expect(lhs.context == rhs.context)
		#expect(try exported(lhs) == exported(rhs))
	}

	@Test("a commit removing this member with an unavailable PSK is pending with the removal")
	func aCommitRemovingThisMemberWithAnUnavailablePSKIsPendingWithTheRemoval() throws {
		let pair = try ProposalValidationTests.pair()
		let id = Self.externalID("removal")
		let bobLeaf = pair.groupB.myLeafIndex
		let sent = try Self.send(
			pair.groupA, as: pair.alice,
			proposals: [.proposal(.preSharedKey(id)), .proposal(.remove(bobLeaf))],
			psk: Self.resolver(id))
		var bob = pair.groupB
		let pending = try Self.pending(try Self.validate(&bob, sent.message))
		#expect(
			pending.effects.events.contains(
				.membershipRemoved(
					leaf: bobLeaf, committer: pair.groupA.myLeafIndex)))
	}

	@Test("two unavailable PSKs are both listed")
	func twoUnavailablePSKsAreBothListed() throws {
		let pair = try ProposalValidationTests.pair()
		let first = Self.externalID("first")
		let second = Self.externalID("second")
		let resolve: Resolver = { id in
			if id == first || id == second { return try Self.secret(0x42) }
			return nil
		}
		let sent = try Self.send(
			pair.groupA, as: pair.alice,
			proposals: [
				.proposal(.preSharedKey(first)), .proposal(.preSharedKey(second)),
			],
			psk: resolve)
		var bob = pair.groupB
		let held = try Self.held(try Self.validate(&bob, sent.message, psk: { _ in nil }))
		#expect(held.preSharedKeyFailures.map(\.id) == [first, second])
		#expect(held.preSharedKeyFailures.allSatisfy { $0.error == nil })
		#expect(held.missingProposals.isEmpty)
		let pending = try Self.pending(try Self.retry(bob, held, psk: resolve))
		try Self.expectConverged(try pending.apply(onto: bob).group, sent.advanced)
	}

	@Test("a commit naming one missing and one stale proposal is rejected")
	func aCommitNamingOneMissingAndOneStaleProposalIsRejected() throws {
		let trio = try ProposalValidationTests.trio()
		var alice = trio.groupA
		var bob = trio.groupB
		var carol = trio.groupC
		var aliceStore = MLS.RFC9420.ProposalStore()
		var refs: [MLS.HashReference] = []
		var carolsProposal: MLS.RFC9420.VerifiedProposal?
		for (member, key) in [(0, trio.bob.signingKey), (1, trio.carol.signingKey)] {
			let proposed =
				member == 0
				? try bob.proposeUpdate(Self.provider, signingKey: key)
				: try carol.proposeUpdate(Self.provider, signingKey: key)
			if member == 1 { carolsProposal = proposed.verified }
			guard case .privateMessage(let framed) = proposed.message else {
				throw Shape.unexpected
			}
			try aliceStore.insert(
				try alice.verify(Self.provider, decryptingProposal: framed),
				Self.provider)
			refs.append(proposed.ref)
		}
		let sent = try Self.send(
			alice, as: trio.alice, proposals: refs.map { .reference($0) },
			store: aliceStore)

		var staleStore = MLS.RFC9420.ProposalStore()
		let verified = try #require(carolsProposal)
		try staleStore.insertMigratedOwnUpdate(
			refs[1],
			MLS.RFC9420.StoredProposal(
				proposal: try #require(verified.proposal), sender: verified.sender,
				epoch: verified.epoch + 7, groupID: verified.groupID))
		let rejection = try Self.rejection(
			try Self.validate(&carol, sent.message, store: staleStore))
		#expect(
			rejection.reason as? MLS.GroupError
				== .referencedProposalWrongEpoch(
					expected: verified.epoch, actual: verified.epoch + 7))
	}

	@Test("a commit held with a lifetime check validates after an added KeyPackage expires")
	func aCommitHeldWithALifetimeCheckValidatesAfterAnAddedKeyPackageExpires() throws {
		let carol = try SelfInteropTests.member(
			"carol-lifetime", lifetime: .init(notBefore: 0, notAfter: 100))
		let add: [MLS.RFC9420.ProposalOrRef] = [.proposal(.add(carol.keyPackage))]

		let inTime = try Self.scenario(extra: add, lifetimeCheck: .at(unixSeconds: 50))
		var bob = inTime.bob
		let held = try Self.held(
			try Self.validate(
				&bob, inTime.sent.message, lifetimeCheck: .at(unixSeconds: 50)))
		let pending = try Self.pending(
			try Self.retry(bob, held, store: inTime.storeWithProposal))
		try Self.expectConverged(try pending.apply(onto: bob).group, inTime.sent.advanced)

		let late = try Self.scenario(extra: add, lifetimeCheck: .unchecked)
		var lateBob = late.bob
		let lateHeld = try Self.held(
			try Self.validate(
				&lateBob, late.sent.message, lifetimeCheck: .at(unixSeconds: 200)))
		_ = try Self.rejection(
			try Self.retry(lateBob, lateHeld, store: late.storeWithProposal))
	}

	@Test("a commit whose proposal is missing names it and processes once it arrives")
	func aCommitWhoseProposalIsMissingNamesItAndProcessesOnceItArrives() throws {
		let s = try Self.scenario()
		var bob = s.bob
		let held = try Self.held(try Self.validate(&bob, s.sent.message))
		#expect(held.missingProposals == [s.ref])
		#expect(held.preSharedKeyFailures.isEmpty)
		#expect(held.sender == s.pair.groupA.myLeafIndex)
		#expect(held.epoch == bob.context.epoch)

		let pending = try Self.pending(
			try Self.retry(bob, held, store: s.storeWithProposal))
		try Self.expectConverged(try pending.apply(onto: bob).group, s.sent.advanced)
	}

	@Test("a commit whose psk closure throws carries the error and processes on retry")
	func aCommitWhosePskClosureThrowsCarriesTheErrorAndProcessesOnRetry() throws {
		let id = Self.externalID("locked")
		let s = try Self.scenario(
			extra: [.proposal(.preSharedKey(id))], psk: Self.resolver(id))
		var bob = s.bob
		let held = try Self.held(
			try Self.validate(
				&bob, s.sent.message, store: s.storeWithProposal,
				psk: { _ in throw Locked() }))
		#expect(held.preSharedKeyFailures.count == 1)
		#expect(held.preSharedKeyFailures.first?.id == id)
		#expect(held.preSharedKeyFailures.first?.error as? Locked == Locked())
		#expect(held.missingProposals.isEmpty)

		let pending = try Self.pending(
			try Self.retry(
				bob, held, store: s.storeWithProposal, psk: Self.resolver(id)))
		try Self.expectConverged(try pending.apply(onto: bob).group, s.sent.advanced)
	}

	@Test("a commit whose psk closure returns nil is held and processes on retry")
	func aCommitWhosePskClosureReturnsNilIsHeldAndProcessesOnRetry() throws {
		let id = Self.externalID("absent")
		let s = try Self.scenario(
			extra: [.proposal(.preSharedKey(id))], psk: Self.resolver(id))
		var bob = s.bob
		let held = try Self.held(
			try Self.validate(&bob, s.sent.message, store: s.storeWithProposal))
		#expect(held.preSharedKeyFailures.count == 1)
		#expect(held.preSharedKeyFailures.first?.id == id)
		#expect(held.preSharedKeyFailures.first?.error == nil)

		let pending = try Self.pending(
			try Self.retry(
				bob, held, store: s.storeWithProposal, psk: Self.resolver(id)))
		try Self.expectConverged(try pending.apply(onto: bob).group, s.sent.advanced)
	}

	@Test("the original message is refused before and after the retry")
	func theOriginalMessageIsRefusedBeforeAndAfterTheRetry() throws {
		let s = try Self.scenario()
		var bob = s.bob
		let consumed = MLS.GroupError.generationAlreadyConsumed(generation: 0)
		let held = try Self.held(try Self.validate(&bob, s.sent.message))
		#expect(throws: consumed) { _ = try Self.validate(&bob, s.sent.message) }

		let pending = try Self.pending(
			try Self.retry(bob, held, store: s.storeWithProposal))
		#expect(throws: consumed) { _ = try Self.validate(&bob, s.sent.message) }

		bob = try pending.apply(onto: bob).group
		#expect(throws: consumed) { _ = try Self.validate(&bob, s.sent.message) }
	}

	@Test("a held commit with a wrong confirmation tag is rejected on retry")
	func aHeldCommitWithAWrongConfirmationTagIsRejectedOnRetry() throws {
		let id = Self.externalID("diverged")
		let s = try Self.scenario(
			extra: [.proposal(.preSharedKey(id))], psk: Self.resolver(id, 0x01))
		var bob = s.bob
		let held = try Self.held(try Self.validate(&bob, s.sent.message))
		let rejection = try Self.rejection(
			try Self.retry(
				bob, held, store: s.storeWithProposal, psk: Self.resolver(id, 0x02))
		)
		#expect(rejection.reason as? MLS.GroupError == .confirmationTagMismatch)
	}

	@Test("a commit naming a stale proposal is rejected")
	func aCommitNamingAStaleProposalIsRejected() throws {
		let s = try Self.scenario()
		var bob = s.bob
		var store = MLS.RFC9420.ProposalStore()
		try store.insertMigratedOwnUpdate(
			s.ref,
			MLS.RFC9420.StoredProposal(
				proposal: try #require(s.bobsProposal.proposal),
				sender: s.bobsProposal.sender, epoch: s.bobsProposal.epoch + 7,
				groupID: s.bobsProposal.groupID))
		let rejection = try Self.rejection(
			try Self.validate(&bob, s.sent.message, store: store))
		#expect(
			rejection.reason as? MLS.GroupError
				== .referencedProposalWrongEpoch(
					expected: s.bobsProposal.epoch,
					actual: s.bobsProposal.epoch + 7))
	}

	@Test("a commit with an unretained resumption PSK is rejected")
	func aCommitWithAnUnretainedResumptionPSKIsRejected() throws {
		let pair = try ProposalValidationTests.pair()
		let id = PskID.resumption(
			MLS.ResumptionPSK(
				usage: .application, groupID: pair.groupA.context.groupID, epoch: 0),
			nonce: Self.provider.randomBytes(Self.provider.hashSize))
		let sent = try Self.send(
			pair.groupA, as: pair.alice, proposals: [.proposal(.preSharedKey(id))])
		var bob = pair.groupB
		var asked = 0
		let rejection = try Self.rejection(
			try Self.validate(
				&bob, sent.message,
				psk: { _ in
					asked += 1
					return nil
				}))
		#expect(rejection.reason as? MLS.GroupError == .unresolvedPreSharedKey)
		#expect(asked == 0)
	}

	@Test("a commit with an invalid proposal list and an unavailable PSK is rejected")
	func aCommitWithAnInvalidProposalListAndAnUnavailablePSKIsRejected() throws {
		let pair = try ProposalValidationTests.pair()
		let carol = try SelfInteropTests.member(
			"carol-expired", lifetime: .init(notBefore: 0, notAfter: 100))
		let id = Self.externalID("ignored")
		let sent = try Self.send(
			pair.groupA, as: pair.alice,
			proposals: [
				.proposal(.add(carol.keyPackage)), .proposal(.preSharedKey(id)),
			],
			psk: Self.resolver(id))
		var bob = pair.groupB
		var asked = 0
		let rejection = try Self.rejection(
			try Self.validate(
				&bob, sent.message,
				psk: { _ in
					asked += 1
					return nil
				}, lifetimeCheck: .at(unixSeconds: 200)))
		#expect(rejection.sender == pair.groupA.myLeafIndex)
		#expect(rejection.reason as? MLS.GroupError != .unresolvedPreSharedKey)
		#expect(asked == 0)
	}

	@Test("a retry after another commit applied throws wrongEpoch")
	func aRetryAfterAnotherCommitAppliedThrowsWrongEpoch() throws {
		let s = try Self.scenario()
		var bob = s.bob
		let held = try Self.held(try Self.validate(&bob, s.sent.message))

		let competitor = try Self.send(s.sent.adopted, as: s.pair.alice, proposals: [])
		bob = try Self.pending(try Self.validate(&bob, competitor.message)).apply(onto: bob)
			.group
		#expect(
			throws: MLS.GroupError.wrongEpoch(
				expected: bob.context.epoch, actual: held.epoch)
		) {
			_ = try Self.retry(bob, held, store: s.storeWithProposal)
		}
	}

	@Test("a retry on another state of the same epoch throws staleBase")
	func aRetryOnAnotherStateOfTheSameEpochThrowsStaleBase() throws {
		let s = try Self.scenario()
		var bob = s.bob
		let held = try Self.held(try Self.validate(&bob, s.sent.message))
		var other = bob
		other.context.confirmedTranscriptHash.append(0x01)
		#expect(throws: MLS.GroupError.staleBase) {
			_ = try Self.retry(other, held, store: s.storeWithProposal)
		}
	}

	@Test("a retry that is still missing something is held again")
	func aRetryThatIsStillMissingSomethingIsHeldAgain() throws {
		let id = Self.externalID("later")
		let s = try Self.scenario(
			extra: [.proposal(.preSharedKey(id))], psk: Self.resolver(id))
		var bob = s.bob
		let first = try Self.held(try Self.validate(&bob, s.sent.message))
		#expect(first.missingProposals == [s.ref])

		let second = try Self.held(
			try Self.retry(bob, first, store: s.storeWithProposal))
		#expect(second.missingProposals.isEmpty)
		#expect(second.preSharedKeyFailures.map(\.id) == [id])

		let pending = try Self.pending(
			try Self.retry(
				bob, second, store: s.storeWithProposal, psk: Self.resolver(id)))
		try Self.expectConverged(try pending.apply(onto: bob).group, s.sent.advanced)
	}

	@Test("a retry on another group at the same epoch throws wrongGroup")
	func aRetryOnAnotherGroupAtTheSameEpochThrowsWrongGroup() throws {
		let s = try Self.scenario()
		var bob = s.bob
		let held = try Self.held(try Self.validate(&bob, s.sent.message))
		var other = bob
		other.context.groupID.append(0x01)
		#expect(throws: MLS.GroupError.wrongGroup) {
			_ = try Self.retry(other, held, store: s.storeWithProposal)
		}
	}

	@Test("a commit with an invalid path and an unavailable PSK is rejected")
	func aCommitWithAnInvalidPathAndAnUnavailablePSKIsRejected() throws {
		let pair = try ProposalValidationTests.pair()
		let record = try #require(pair.groupA.tree.leaf(at: pair.groupA.myLeafIndex))
		var leaf = try MLS.RFC9420.LeafNode(mlsEncoded: record.encoded)
		leaf.source = .commit(parentHash: Data(repeating: 1, count: Self.provider.hashSize))
		leaf.signature = try MLS.signWithLabel(
			Self.provider, privateKey: pair.alice.signingKey, label: "LeafNodeTBS",
			content: try leaf.toBeSigned(
				placement: .inGroup(
					groupID: pair.groupA.context.groupID,
					leafIndex: pair.groupA.myLeafIndex)))
		let framed = MLS.RFC9420.FramedContent(
			groupID: pair.groupA.context.groupID, epoch: pair.groupA.context.epoch,
			sender: .member(pair.groupA.myLeafIndex), authenticatedData: Data(),
			content: .commit(
				.init(
					proposals: [
						.proposal(.preSharedKey(Self.externalID("absent")))
					],
					path: .init(leafNode: leaf, nodes: []))))
		let signed = try MLS.RFC9420.signPrivate(
			Self.provider, content: framed, groupContext: pair.groupA.context,
			signingKey: pair.alice.signingKey)
		var sealing = pair.groupA
		let message = try sealing.sealHandshakeCommit(
			membershipIndex: 0, Self.provider, epoch: framed.epoch, framed: framed,
			signature: signed.signature,
			confirmationTag: MLS.ConfirmationTag(
				Data(repeating: 0xAB, count: Self.provider.hashSize)),
			reuseGuard: MLS.Framing.ReuseGuard(Self.provider.randomBytes(4)),
			paddingLength: 0)

		var bob = pair.groupB
		var asked = 0
		let validation = try bob.validate(
			Self.provider, decryptingCommit: message, proposals: .init(),
			psk: { _ in
				asked += 1
				return nil
			}, lifetimeCheck: .unchecked)
		let rejection = try Self.rejection(validation)
		#expect(rejection.reason as? MLS.GroupError == .updatePathReusesCommitterKey)
		#expect(asked == 0)
	}
}
