import Foundation
import MLSCodec
import MLSCrypto
import Testing

@testable import MLSProfileRFC9420

enum TrioFixture {
	static let provider = ConstructedRejectionTests.provider

	/// A 3-member group (Alice, Bob, Carol) with Alice and Bob as two local
	/// memberships of one composite, plus Carol's standalone remote view — the
	/// remote committer these tests receive from. All are at the same epoch.
	struct Trio {
		var alice: SelfInteropTests.Member
		var bob: SelfInteropTests.Member
		var carol: SelfInteropTests.Member
		/// {Alice (leaf 0), Bob (leaf 1)} — siblings, decap at the same node.
		var multi: MLS.RFC9420.Group
		var aliceView: MLS.RFC9420.Group
		var bobView: MLS.RFC9420.Group
		var carolView: MLS.RFC9420.Group
	}

	static func trio() throws -> Trio {
		// `.appDataUpdate` advertised by all three: `AppDataUpdateProposalTests`
		// reuses this trio to commit one, which the §12.2/§13.2 roster-support
		// check requires every processing member to list.
		let alice = try SelfInteropTests.member(
			"alice", capabilityProposals: [.init(.appDataUpdate)])
		let bob = try SelfInteropTests.member(
			"bob", capabilityProposals: [.init(.appDataUpdate)])
		let carol = try SelfInteropTests.member(
			"carol", capabilityProposals: [.init(.appDataUpdate)])

		var groupA = try SelfInteropTests.createGroup(alice)
		let addBob = try groupA.commitAndApply(
			provider, proposals: [.proposal(.add(bob.keyPackage))],
			signingKey: alice.signingKey, randomness: .generate(provider),
			framing: .publicMessage)
		groupA = addBob.group
		var groupB = try MLS.RFC9420.Group.join(
			provider, welcome: try #require(addBob.welcome),
			credentials: bob.joinCredentials, psk: { _ in nil })

		let addCarol = try groupA.commitAndApply(
			provider, proposals: [.proposal(.add(carol.keyPackage))],
			signingKey: alice.signingKey, randomness: .generate(provider),
			framing: .publicMessage)
		groupA = addCarol.group
		guard case .publicMessage(let addCarolMsg) = addCarol.commit else {
			throw TestError.expectedPublicCommit
		}
		try groupB.process(
			provider, commit: addCarolMsg, proposals: .init(), psk: { _ in nil })
		let groupC = try MLS.RFC9420.Group.join(
			provider, welcome: try #require(addCarol.welcome),
			credentials: carol.joinCredentials, psk: { _ in nil })

		let multi = MLS.RFC9420.Group(
			core: groupA.core,
			memberships: [groupA.memberships[0], groupB.memberships[0]])
		return Trio(
			alice: alice, bob: bob, carol: carol, multi: multi, aliceView: groupA,
			bobView: groupB, carolView: groupC)
	}

	enum TestError: Error { case expectedPublicCommit }

	/// Carol's commit, public-framed, as the raw message a composite receives.
	static func remoteCommit(
		_ carolView: inout MLS.RFC9420.Group, _ carol: SelfInteropTests.Member
	)
		throws -> MLS.RFC9420.PublicMessage
	{
		let out = try carolView.commitAndApply(
			provider, proposals: [], signingKey: carol.signingKey,
			randomness: .generate(provider), framing: .publicMessage)
		guard case .publicMessage(let message) = out.commit else {
			throw TestError.expectedPublicCommit
		}
		return message
	}
}
