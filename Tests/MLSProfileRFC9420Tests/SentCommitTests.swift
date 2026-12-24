import Foundation
import MLSCodec
import MLSCrypto
import SecretBytes
import Testing

@testable import MLSProfileRFC9420

@Suite("Sending a commit in place")
struct SentCommitTests {
	static let provider = ConstructedRejectionTests.provider

	enum Failure: CaseIterable {
		case signer, preSharedKey, seal
	}
	struct Injected: Error {}

	@Test("private sends in a row use different generations")
	func consecutivePrivateSendsUseDifferentGenerations() throws {
		let provider = Self.provider
		var pair = try ConstructedRejectionTests.pair()
		for _ in 0..<2 {
			let sent = try pair.groupA.commit(
				provider, proposals: [], signingKey: pair.alice.signingKey,
				randomness: .generate(provider), lifetimeCheck: .unchecked)
			guard case .privateMessage(let commit) = sent.message else {
				Issue.record("expected a privateMessage-framed commit")
				return
			}
			_ = try pair.groupB.validate(
				provider, decryptingCommit: commit, proposals: .init(),
				psk: { _ in nil })
		}
		let proposed = try pair.groupA.proposeUpdate(
			provider, signingKey: pair.alice.signingKey)
		guard case .privateMessage(let proposal) = proposed.message else {
			Issue.record("expected a privateMessage-framed proposal")
			return
		}
		_ = try pair.groupB.verify(provider, decryptingProposal: proposal)
	}

	@Test("a commit that throws leaves the group unchanged", arguments: Failure.allCases)
	func throwingCommitLeavesGroupUnchanged(_ failure: Failure) throws {
		let provider = Self.provider
		var pair = try ConstructedRejectionTests.pair()
		let before = try pair.groupA.makeSnapshot()
		let signing = MLS.RFC9420.signingClosure(provider, pair.alice.signingKey)
		let psk = MLS.RFC9420.PreSharedKeyIdentifier.external(
			pskID: Data("psk".utf8), nonce: Data(repeating: 1, count: provider.hashSize)
		)
		do {
			_ = try pair.groupA.commit(
				failure == .seal
					? FailingSealProvider(inner: provider) : provider,
				proposals: failure == .preSharedKey
					? [.proposal(.preSharedKey(psk))] : [],
				sign: {
					if failure == .signer, $0.role == .framedContent {
						throw Injected()
					}
					return try signing($0)
				},
				randomness: .generate(provider), lifetimeCheck: .unchecked,
				psk: { _ in throw Injected() })
			Issue.record("expected the commit to throw")
		} catch is Injected {
			#expect(failure != .seal)
		} catch is FailingSealProvider.SealFailed {
			#expect(failure == .seal)
		}
		#expect(try pair.groupA.makeSnapshot() == before)
	}

	@Test("a public commit leaves the group unchanged until it is applied")
	func publicCommitLeavesGroupUnchanged() throws {
		let provider = Self.provider
		var pair = try ConstructedRejectionTests.pair()
		let before = try pair.groupA.makeSnapshot()
		let epoch = pair.groupA.context.epoch
		let sent = try pair.groupA.commit(
			provider, proposals: [], signingKey: pair.alice.signingKey,
			randomness: .generate(provider), lifetimeCheck: .unchecked,
			framing: .publicMessage)
		#expect(try pair.groupA.makeSnapshot() == before)
		let applied = try sent.takePending().apply(onto: pair.groupA).group
		#expect(applied.context.epoch == epoch + 1)
	}

	@Test("an unapplied commit doesn't stop the next one from applying on both sides")
	func unappliedCommitOnlySkipsAGeneration() throws {
		let provider = Self.provider
		var pair = try ConstructedRejectionTests.pair()
		_ = try pair.groupA.commit(
			provider, proposals: [], signingKey: pair.alice.signingKey,
			randomness: .generate(provider), lifetimeCheck: .unchecked)
		let sent = try pair.groupA.commit(
			provider, proposals: [], signingKey: pair.alice.signingKey,
			randomness: .generate(provider), lifetimeCheck: .unchecked)
		guard case .privateMessage(let commit) = sent.message else {
			Issue.record("expected a privateMessage-framed commit")
			return
		}
		let applied = try sent.takePending().apply(onto: pair.groupA).group
		try pair.groupB.process(
			provider, privateCommit: commit, proposals: .init(), psk: { _ in nil })
		#expect(pair.groupB.context == applied.context)
	}

	@Test(
		"SentCommit.pending applies onto the sender's group, and staleBase after a competitor"
	)
	func pendingAppliesAfterAffirmation() throws {
		let provider = Self.provider
		var pair = try ConstructedRejectionTests.pair()
		let baseEpoch = pair.groupA.context.epoch
		let first = try pair.groupA.commit(
			provider, proposals: [], signingKey: pair.alice.signingKey,
			randomness: .generate(provider), lifetimeCheck: .unchecked)
		let competitor = try pair.groupA.commit(
			provider, proposals: [], signingKey: pair.alice.signingKey,
			randomness: .generate(provider), lifetimeCheck: .unchecked)
		let advanced = try first.takePending().apply(onto: pair.groupA).group
		#expect(advanced.context.epoch == baseEpoch + 1)
		do {
			_ = try competitor.takePending().apply(onto: advanced)
			Issue.record("expected staleBase")
		} catch MLS.RFC9420.GroupError.staleBase {
		}
	}

	/// The commit is sealed in the old epoch, so that epoch's store must last
	/// until the seal even when nothing is retained past the current epoch.
	@Test(
		"a private commit at messageSecretsDepth 0 succeeds; the old-epoch store is dropped only at apply"
	)
	func privateCommitAtZeroRetentionDepth() throws {
		let provider = Self.provider
		let pair = try ConstructedRejectionTests.pair()
		var alice = pair.groupA
		alice.retention = .init(messageSecretsDepth: 0)
		let baseEpoch = alice.context.epoch
		let sent = try alice.commit(
			provider, proposals: [], signingKey: pair.alice.signingKey,
			randomness: .generate(provider), lifetimeCheck: .unchecked)
		guard case .privateMessage(let commit) = sent.message else {
			Issue.record("expected a privateMessage-framed commit")
			return
		}
		#expect(alice.messageSecrets[baseEpoch] != nil)
		var advanced = try sent.takePending().apply(onto: alice).group
		#expect(advanced.context.epoch == baseEpoch + 1)
		#expect(advanced.messageSecrets[baseEpoch] == nil)
		#expect(
			throws: MLS.RFC9420.GroupError.messageFromUnretainedEpoch(epoch: baseEpoch)
		) {
			_ = try advanced.validate(
				provider, decryptingCommit: commit, proposals: .init(),
				psk: { _ in nil })
		}
	}

	@Test(
		"an Update proposal whose seal fails leaves the group unchanged",
		.disabled("Update throws are not yet atomic"))
	func updateWithFailingSealLeavesGroupUnchanged() throws {
		let provider = Self.provider
		var pair = try ConstructedRejectionTests.pair()
		let before = try pair.groupA.makeSnapshot()
		#expect(throws: FailingSealProvider.SealFailed.self) {
			_ = try pair.groupA.proposeUpdate(
				FailingSealProvider(inner: provider),
				signingKey: pair.alice.signingKey)
		}
		#expect(try pair.groupA.makeSnapshot() == before)
	}

	@Test(
		"an Update proposal framed with the wrong key leaves the group unchanged",
		.disabled("Update throws are not yet atomic"))
	func updateWithWrongFramingKeyLeavesGroupUnchanged() throws {
		let provider = Self.provider
		var pair = try ConstructedRejectionTests.pair()
		let before = try pair.groupA.makeSnapshot()
		let right = MLS.RFC9420.signingClosure(provider, pair.alice.signingKey)
		let wrong = MLS.RFC9420.signingClosure(
			provider, try SelfInteropTests.member("mallory").signingKey)
		#expect(throws: MLS.CryptoError.self) {
			_ = try pair.groupA.proposeUpdate(
				provider,
				sign: { try $0.role == .framedContent ? wrong($0) : right($0) })
		}
		#expect(try pair.groupA.makeSnapshot() == before)
	}
}
