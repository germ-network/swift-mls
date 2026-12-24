import Foundation
import MLSCodec
import MLSCrypto
import MLSVocabulary
import SecretBytes
import Testing

@testable import MLSProfileSlim

@Suite("Sending handshake messages in place")
struct SendInPlaceTests {
	typealias Slim = MLS.Slim

	enum Send: CaseIterable {
		case commit, proposal, update
	}
	enum Failure: CaseIterable {
		case signer, seal
	}
	struct Injected: Error {}

	private func send(
		_ kind: Send, from group: inout Slim.Group, _ member: Fixture.Member,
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

	@Test("private sends in a row use different generations")
	func consecutivePrivateSendsUseDifferentGenerations() throws {
		var (alice, bob, a, b) = try Fixture.pair()
		for kind in [Send.commit, .proposal, .update, .commit] {
			let sent = try send(kind, from: &a, alice, alice.provider)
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
		"a send that throws leaves the group unchanged",
		arguments: Send.allCases, Failure.allCases)
	func throwingSendLeavesGroupUnchanged(_ kind: Send, _ failure: Failure) throws {
		var (alice, _, a, _) = try Fixture.pair()
		let before = try a.makeSnapshot()
		let signing = alice.sign
		do {
			_ = try send(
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
			Issue.record("expected the send to throw")
		} catch is Injected {
			#expect(failure == .signer)
		} catch is FailingSealProvider.SealFailed {
			#expect(failure == .seal)
		}
		#expect(try a.makeSnapshot() == before)
	}

	@Test(
		"a public commit or proposal leaves the group unchanged",
		arguments: [Send.commit, .proposal])
	func publicSendLeavesGroupUnchanged(_ kind: Send) throws {
		var (alice, _, a, _) = try Fixture.pair()
		let before = try a.makeSnapshot()
		_ = try send(kind, from: &a, alice, alice.provider, framing: .clear)
		#expect(try a.makeSnapshot() == before)
	}

	@Test("a public Update proposal keeps only its new secret key")
	func publicUpdateKeepsItsSecret() throws {
		var (alice, _, a, _) = try Fixture.pair()
		let before = a
		_ = try send(.update, from: &a, alice, alice.provider, framing: .clear)
		#expect(a.membership.pendingUpdate?.updates.count == 1)
		a.membership.pendingUpdate = nil
		#expect(try a.makeSnapshot() == before.makeSnapshot())
	}
}
