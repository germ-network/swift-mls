import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import Testing

@Suite("Properties read before a consuming call stay valid after it")
struct ReadThenConsumeTests {
	@Test func sentCommitTaken() throws {
		let f = try Founding()
		#expect(try Probe.taken(f.sent(), onto: f.group) == [1, 1, 1, 1])
	}

	@Test func sentCommitPassedOn() throws {
		let f = try Founding()
		#expect(try Probe.passedOn(f.sent(), onto: f.group) == [1, 1, 1, 1])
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
		func transition() throws -> MLS.Slim.Transition<MLS.CommitEffects> {
			try f.sent().takePending().apply(onto: f.group)
		}
		#expect(try Probe.group(transition()) == [1, 1])
		#expect(try Probe.output(transition()) == [1, 1, 1])
		#expect(try Probe.outputHandedOn(transition()) == [1, 1, 1])
	}
}

private struct Founding {
	let alice: Fixture.Member
	let bob: Fixture.Member
	let group: MLS.Slim.Group

	init() throws {
		alice = try Fixture.member()
		bob = try Fixture.member(identity: "bob")
		group = try alice.create()
	}

	func sent() throws -> MLS.Slim.SentCommit {
		var group = group
		return try group.commit(
			alice.provider, proposals: [Fixture.add(bob)], carrier: bob.carrier,
			sign: alice.sign, randomness: nil, lifetimeCheck: .unchecked)
	}
}

/// The optimizer only turns these reads into borrows when every use is a
/// concrete, non-inlined borrow, so `#expect` cannot take the values directly.
private enum Probe {
	typealias Slim = MLS.Slim

	@inline(never) static func use(_ message: Slim.Message) -> Int {
		(try? message.mlsEncoded())?.isEmpty == false ? 1 : 0
	}
	@inline(never) static func use(_ carrier: Slim.LargeObjectCarrier) -> Int {
		carrier.signatures.isEmpty ? 0 : 1
	}
	@inline(never) static func use(_ welcome: Slim.SentWelcome?) -> Int {
		welcome?.message.secrets.count ?? 0
	}
	@inline(never) static func use(_ effects: MLS.CommitEffects) -> Int {
		effects.events.count {
			if case .added = $0 { true } else { false }
		}
	}
	@inline(never) static func use(_ context: MLS.GroupContext) -> Int {
		context.groupID.isEmpty ? -1 : Int(context.epoch)
	}
	@inline(never) static func use(_ group: Slim.Group) -> Int { Int(group.epoch) }
	@inline(never) static func use(
		_ tree: MLS.TreeKEM.RatchetTree<Slim.HPKEPublicKeyRef>
	) -> Int {
		Int(tree.serializedNodeCount)
	}

	@inline(never) static func pass(_ sent: consuming Slim.SentCommit) -> Slim.PendingCommit {
		sent.takePending()
	}

	@inline(never) static func taken(
		_ sent: consuming Slim.SentCommit, onto live: Slim.Group
	) throws -> [Int] {
		let message = sent.message
		let carrier = sent.carrier
		let welcome = sent.welcome
		let group = try sent.takePending().apply(onto: live).group
		return [use(message), use(carrier), use(welcome), use(group)]
	}

	@inline(never) static func passedOn(
		_ sent: consuming Slim.SentCommit, onto live: Slim.Group
	) throws -> [Int] {
		let message = sent.message
		let carrier = sent.carrier
		let welcome = sent.welcome
		let group = try pass(sent).apply(onto: live).group
		return [use(message), use(carrier), use(welcome), use(group)]
	}

	@inline(never) static func nested(
		_ sent: consuming Slim.SentCommit, onto live: Slim.Group
	) throws -> [Int] {
		let effects = sent.pending.effects
		let newContext = sent.pending.newContext
		let base = sent.pending.base
		_ = try sent.takePending().apply(onto: live).group
		return [use(effects), use(newContext), use(base)]
	}

	@inline(never) static func applied(
		_ pending: consuming Slim.PendingCommit, onto live: Slim.Group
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
		_ transition: consuming Slim.Transition<MLS.CommitEffects>
	) -> [Int] {
		let group = transition.group
		let taken = transition.takeOutput()
		return [use(group), use(taken)]
	}

	@inline(never) static func output(
		_ transition: consuming Slim.Transition<MLS.CommitEffects>
	) -> [Int] {
		let group = transition.group
		let output = transition.output
		let taken = transition.takeOutput()
		return [use(group), use(output), use(taken)]
	}

	@inline(never) static func take(
		_ transition: consuming Slim.Transition<MLS.CommitEffects>
	) -> MLS.CommitEffects {
		transition.takeOutput()
	}

	@inline(never) static func outputHandedOn(
		_ transition: consuming Slim.Transition<MLS.CommitEffects>
	) -> [Int] {
		let group = transition.group
		let output = transition.output
		let taken = take(transition)
		return [use(group), use(output), use(taken)]
	}
}
