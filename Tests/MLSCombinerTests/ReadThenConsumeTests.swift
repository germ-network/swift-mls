import Foundation
import MLSCodec
import MLSCombiner
import MLSCrypto
import MLSProfileRFC9420
import SecretBytes
import Testing

private typealias Support = CombinerTestSupport

@Suite("Properties read before a consuming call stay valid after it")
struct ReadThenConsumeTests {
	@Test func sentCommitTaken() throws {
		let f = try Founding()
		#expect(try Probe.taken(f.sent(), onto: f.group) == Probe.expectedTaken)
	}

	@Test func sentCommitPassedOn() throws {
		let f = try Founding()
		#expect(try Probe.passedOn(f.sent(), onto: f.group) == Probe.expectedTaken)
	}

	@Test func sentCommitPendingProperties() throws {
		let f = try Founding()
		#expect(try Probe.nested(f.sent(), onto: f.group) == [1, 1, 0])
	}

	@Test func pendingCommit() throws {
		let f = try Founding()
		#expect(
			try Probe.applied(f.sent().takePending(), onto: f.group) == [1, 1, 0, 3])
	}

	@Test func transition() throws {
		let f = try Founding()
		func transition() throws -> MLS.RFC9420.Transition<MLS.RFC9420.CommitEffects> {
			try f.sent().takePending().apply(onto: f.group)
		}
		#expect(try Probe.group(transition()) == [1, 1])
		#expect(try Probe.output(transition()) == [1, 1, 1])
		#expect(try Probe.outputHandedOn(transition()) == [1, 1, 1])
	}

	@Test func pendingJoin() throws {
		let f = try Founding()
		let sent = try f.sent()
		guard let welcome = sent.welcome else {
			Issue.record("expected a Welcome")
			return
		}
		func joining() throws -> MLS.RFC9420.PendingJoin {
			try MLS.RFC9420.Group.joining(
				Support.provider, welcome: welcome,
				credentials: f.peer.joinCredentials, psk: { _ in nil })
		}
		let expected = [2, Support.provider.hashSize, 1, 1]
		#expect(try Probe.joined(joining()) == expected)
		#expect(try Probe.joinedHandedOn(joining()) == expected)
	}

	@Test func pendingJoinPair() throws {
		let founder = try Support.member("alice")
		let peer = try Support.member("bob")
		let welcome = try Support.welcomePair(founder: founder, peer: peer)
		func joining() throws -> MLS.Combiner.PendingJoinPair {
			try MLS.Combiner.CombinerGroup.joining(
				welcome: welcome, classicalCredentials: peer.joinCredentials,
				pqCredentials: peer.pqJoinCredentials,
				classicalProvider: Support.provider, pqProvider: Support.pqProvider)
		}
		#expect(try Probe.adopted(joining()) == [2, 2, 1])
		#expect(try Probe.adoptedHandedOn(joining()) == [2, 2, 1])
	}
}

private struct Founding {
	let peer: Support.Member
	let creation: MLS.Combiner.HalfCreation
	let group: MLS.RFC9420.Group

	init() throws {
		let founder = try Support.member("alice")
		peer = try Support.member("bob")
		creation = try Support.halfCreation(founder: founder, peer: peer)
		group = try MLS.RFC9420.Group.create(
			Support.provider, groupID: creation.groupID, leafNode: creation.leafNode,
			leafSecretKey: creation.leafSecretKey, epochSecret: creation.epochSecret,
			lifetimeCheck: .unchecked)
	}

	func sent() throws -> MLS.RFC9420.SentCommit {
		var group = group
		return try group.commit(
			Support.provider, proposals: [.proposal(.add(creation.peerKeyPackage))],
			signingKey: creation.signingKey, randomness: creation.randomness,
			lifetimeCheck: .unchecked, framing: .publicMessage, psk: { _ in nil })
	}
}

/// The optimizer only turns these reads into borrows when every use is a
/// concrete, non-inlined borrow, so `#expect` cannot take the values directly.
private enum Probe {
	typealias RFC9420 = MLS.RFC9420

	static let expectedTaken = [1, 1, 1]

	@inline(never) static func use(_ welcome: RFC9420.Welcome?) -> Int {
		welcome?.secrets.count ?? 0
	}
	@inline(never) static func use(_ message: RFC9420.Message) -> Int {
		guard case .publicMessage(let commit) = message else { return 0 }
		return commit.content.groupID.isEmpty ? 0 : 1
	}
	@inline(never) static func use(_ effects: RFC9420.CommitEffects) -> Int {
		effects.events.count {
			if case .added = $0 { true } else { false }
		}
	}
	@inline(never) static func use(_ context: RFC9420.GroupContext) -> Int {
		context.groupID.isEmpty ? -1 : Int(context.epoch)
	}
	@inline(never) static func use(_ group: RFC9420.Group) -> Int {
		Int(group.context.epoch)
	}
	@inline(never) static func use(_ roster: [RFC9420.RosterEntry]) -> Int { roster.count }
	@inline(never) static func use(_ reference: MLS.HashReference) -> Int {
		reference.data.count
	}
	@inline(never) static func use(_ half: MLS.Combiner.HalfJoin) -> Int { half.roster.count }
	@inline(never) static func use(_ tree: RFC9420.RatchetTree) -> Int {
		Int(tree.serializedNodeCount)
	}

	@inline(never) static func pass(
		_ sent: consuming RFC9420.SentCommit
	) -> RFC9420.PendingCommit {
		sent.takePending()
	}

	@inline(never) static func taken(
		_ sent: consuming RFC9420.SentCommit, onto live: RFC9420.Group
	) throws -> [Int] {
		let message = sent.message
		let welcome = sent.welcome
		let group = try sent.takePending().apply(onto: live).group
		return [use(message), use(welcome), use(group)]
	}

	@inline(never) static func passedOn(
		_ sent: consuming RFC9420.SentCommit, onto live: RFC9420.Group
	) throws -> [Int] {
		let message = sent.message
		let welcome = sent.welcome
		let group = try pass(sent).apply(onto: live).group
		return [use(message), use(welcome), use(group)]
	}

	@inline(never) static func nested(
		_ sent: consuming RFC9420.SentCommit, onto live: RFC9420.Group
	) throws -> [Int] {
		let effects = sent.pending.effects
		let newContext = sent.pending.newContext
		let base = sent.pending.base
		_ = try sent.takePending().apply(onto: live).group
		return [use(effects), use(newContext), use(base)]
	}

	@inline(never) static func applied(
		_ pending: consuming RFC9420.PendingCommit, onto live: RFC9420.Group
	) throws -> [Int] {
		let effects = pending.effects
		let newContext = pending.newContext
		let base = pending.base
		let newTree = pending.newTree
		_ = try pending.apply(onto: live).group
		return [use(effects), use(newContext), use(base), use(newTree)]
	}

	/// Reads `group` alone: reading another property too hides the fault.
	@inline(never) static func group(
		_ transition: consuming RFC9420.Transition<RFC9420.CommitEffects>
	) -> [Int] {
		let group = transition.group
		let taken = transition.takeOutput()
		return [use(group), use(taken)]
	}

	@inline(never) static func output(
		_ transition: consuming RFC9420.Transition<RFC9420.CommitEffects>
	) -> [Int] {
		let group = transition.group
		let output = transition.output
		let taken = transition.takeOutput()
		return [use(group), use(output), use(taken)]
	}

	@inline(never) static func joined(_ join: consuming RFC9420.PendingJoin) -> [Int] {
		let roster = join.roster
		let keyPackage = join.consumedKeyPackage
		let context = join.context
		let group = join.apply().group
		return [use(roster), use(keyPackage), use(context), use(group)]
	}

	@inline(never) static func adopted(
		_ pair: consuming MLS.Combiner.PendingJoinPair
	) -> [Int] {
		let classical = pair.classical
		let pq = pair.pq
		let group = pair.apply()
		return [use(classical), use(pq), use(group.classical)]
	}

	@inline(never) static func take(
		_ transition: consuming RFC9420.Transition<RFC9420.CommitEffects>
	) -> RFC9420.CommitEffects {
		transition.takeOutput()
	}

	@inline(never) static func outputHandedOn(
		_ transition: consuming RFC9420.Transition<RFC9420.CommitEffects>
	) -> [Int] {
		let group = transition.group
		let output = transition.output
		let taken = take(transition)
		return [use(group), use(output), use(taken)]
	}

	@inline(never) static func adopt(_ join: consuming RFC9420.PendingJoin) -> RFC9420.Group {
		join.apply().group
	}

	@inline(never) static func joinedHandedOn(
		_ join: consuming RFC9420.PendingJoin
	) -> [Int] {
		let roster = join.roster
		let keyPackage = join.consumedKeyPackage
		let context = join.context
		let group = adopt(join)
		return [use(roster), use(keyPackage), use(context), use(group)]
	}

	@inline(never) static func adopt(
		_ pair: consuming MLS.Combiner.PendingJoinPair
	) -> MLS.Combiner.CombinerGroup {
		pair.apply()
	}

	@inline(never) static func adoptedHandedOn(
		_ pair: consuming MLS.Combiner.PendingJoinPair
	) -> [Int] {
		let classical = pair.classical
		let pq = pair.pq
		let group = adopt(pair)
		return [use(classical), use(pq), use(group.classical)]
	}
}
