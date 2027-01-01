import Foundation
import MLSCodec
import MLSCrypto
import MLSVocabulary
import SecretBytes
import Testing

@testable import MLSProfileSlim

@Suite("Constructing handshake messages in place")
struct ConstructInPlaceTests {
	typealias Slim = MLS.Slim

	enum Handshake: CaseIterable {
		case commit, proposal, update
	}
	enum Failure: CaseIterable {
		case signer, seal
	}
	struct Injected: Error {}

	private func construct(
		_ kind: Handshake, from group: inout Slim.Group, _ member: Fixture.Member,
		_ provider: any MLS.CipherSuiteProvider, framing: Slim.Envelope = .encrypted,
		sign: MLS.SigningClosure? = nil
	) throws -> (message: Slim.Message, carrier: Slim.LargeObjectCarrier) {
		let sign = sign ?? member.sign
		switch kind {
		case .commit:
			let sent = try group.commit(
				provider, sign: sign, randomness: .generate(provider),
				lifetimeCheck: .unchecked, framing: framing)
			return (sent.message, sent.carrier)
		case .proposal:
			let sent = try group.propose(
				provider, .remove(MLS.LeafIndex(value: 1)), sign: sign,
				framing: framing)
			return (sent.message, sent.carrier)
		case .update:
			let sent = try group.proposeUpdate(
				provider, encryptionKey: provider.hpkeGenerateKeyPair(), sign: sign,
				framing: framing)
			return (sent.message, sent.carrier)
		}
	}

	@Test("private messages constructed in a row use different generations")
	func consecutivePrivateMessagesUseDifferentGenerations() throws {
		var (alice, bob, a, b) = try Fixture.pair()
		for kind in [Handshake.commit, .proposal, .update, .commit] {
			let sent = try construct(kind, from: &a, alice, alice.provider)
			if kind == .commit {
				_ = try b.validate(
					bob.provider, decryptingCommit: try sent.message.asPrivate,
					carrier: sent.carrier,
					lifetimeCheck: .unchecked)
			} else {
				_ = try b.verify(
					bob.provider,
					decryptingProposal: try sent.message.asPrivate,
					carrier: sent.carrier)
			}
		}
	}

	@Test(
		"a construction that throws leaves the group unchanged",
		arguments: Handshake.allCases, Failure.allCases)
	func throwingConstructionLeavesGroupUnchanged(_ kind: Handshake, _ failure: Failure) throws
	{
		var (alice, _, a, _) = try Fixture.pair()
		let before = try a.makeSnapshot()
		let signing = alice.sign
		do {
			_ = try construct(
				kind, from: &a, alice,
				failure == .seal
					? FailingSealProvider(inner: alice.provider)
					: alice.provider,
				sign: {
					if failure == .signer, $0.role == .framedContent {
						throw Injected()
					}
					return try signing($0)
				})
			Issue.record("expected construction to throw")
		} catch is Injected {
			#expect(failure == .signer)
		} catch is FailingSealProvider.SealFailed {
			#expect(failure == .seal)
		}
		#expect(try a.makeSnapshot() == before)
	}

	@Test(
		"a public commit or proposal leaves the group unchanged",
		arguments: [Handshake.commit, .proposal])
	func publicMessageLeavesGroupUnchanged(_ kind: Handshake) throws {
		var (alice, _, a, _) = try Fixture.pair()
		let before = try a.makeSnapshot()
		_ = try construct(kind, from: &a, alice, alice.provider, framing: .clear)
		#expect(try a.makeSnapshot() == before)
	}

	@Test("a public Update proposal keeps only its new secret key")
	func publicUpdateKeepsItsSecret() throws {
		var (alice, _, a, _) = try Fixture.pair()
		let before = a
		_ = try construct(.update, from: &a, alice, alice.provider, framing: .clear)
		#expect(a.localClient.pendingUpdate?.updates.count == 1)
		a.localClient.pendingUpdate = nil
		#expect(try a.makeSnapshot() == before.makeSnapshot())
	}
}
