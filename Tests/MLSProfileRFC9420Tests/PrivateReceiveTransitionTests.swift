import Foundation
import MLSCodec
import MLSCrypto
import Testing

@testable import MLSProfileRFC9420

/// Decrypting a `PrivateMessage` advances a ratchet (a §9.2 consumption).
/// `validate` and `verify` record it on the group in place; `unprotecting`
/// returns it in a `Transition`.
@Suite("Private receive (D17 §1.1)")
struct PrivateReceiveTransitionTests {
	static let provider = ConstructedRejectionTests.provider

	/// The consumption-on-validate property, and its "decline keeps it consumed"
	/// corollary: `validate(decryptingCommit:)` advances the receiver's ratchet at
	/// validation, so an application that declines to apply the delta still
	/// rejects a replay of the same commit.
	@Test(
		"validate(decryptingCommit:) consumes at validation; declining still rejects a replay"
	)
	func validatingPrivateCommitConsumesOnValidate() throws {
		let provider = Self.provider
		let pair = try ConstructedRejectionTests.pair()
		let alice = pair.groupA
		var bob = pair.groupB

		let commitOut = try alice.committing(
			provider, proposals: [], signingKey: pair.alice.signingKey,
			randomness: .generate(provider),
			lifetimeCheck: .unchecked, framing: .privateMessage)
		guard case .privateMessage(let privateCommit) = commitOut.output.message else {
			Issue.record("expected a privateMessage-framed commit")
			return
		}

		// Decline: keep the post-consumption group, drop the (valid) delta.
		_ = try bob.validate(
			provider, decryptingCommit: privateCommit, proposals: .init(),
			psk: { _ in nil })

		// The ratchet advanced at validation, so a replay of the same commit is
		// rejected — the consumption survived the decline.
		#expect(
			throws: MLS.RFC9420.GroupError.generationAlreadyConsumed(generation: 0)
		) {
			_ = try bob.validate(
				provider, decryptingCommit: privateCommit, proposals: .init(),
				psk: { _ in nil })
		}
	}

	/// A `.pending` (valid) commit: apply the delta to advance the epoch.
	@Test("validate(decryptingCommit:) then apply advances the epoch")
	func validatingPrivateCommitThenApply() throws {
		let provider = Self.provider
		let pair = try ConstructedRejectionTests.pair()
		let alice = pair.groupA
		var bob = pair.groupB
		let baseEpoch = bob.context.epoch

		let commitOut = try alice.committing(
			provider, proposals: [], signingKey: pair.alice.signingKey,
			randomness: .generate(provider),
			lifetimeCheck: .unchecked, framing: .privateMessage)
		guard case .privateMessage(let privateCommit) = commitOut.output.message else {
			Issue.record("expected a privateMessage-framed commit")
			return
		}

		let validation = try bob.validate(
			provider, decryptingCommit: privateCommit, proposals: .init(),
			psk: { _ in nil })
		switch consume validation {
		case .pending(let pending):
			let advanced = try pending.apply(onto: bob).group
			#expect(advanced.context.epoch == baseEpoch + 1)
		case .rejected(let rejection):
			Issue.record("expected .pending, got .rejected: \(rejection.reason)")
		case .unresolved:
			Issue.record("expected .pending, got .unresolved")
		}
	}

	/// An authentic but invalid commit is `.rejected`, not thrown: its
	/// consumption is kept (a §9.2 MUST — the AEAD opened), and the app (the AS)
	/// learns who sent it. Here Bob's store holds the referenced
	/// proposal Alice committed under a stale epoch, so validation fails after a successful decrypt.
	@Test("an authentic-but-invalid commit is .rejected with its consumption kept")
	func validatingPrivateCommitRejectedKeepsConsumption() throws {
		let provider = Self.provider
		let pair = try ProposalValidationTests.pair()
		var alice = pair.groupA
		var bob = pair.groupB
		let aliceLeaf = alice.myLeafIndex
		let epoch = bob.context.epoch

		// Bob proposes (private); Alice verifies it and commits it by reference.
		let proposed = try bob.proposeUpdate(
			provider, signingKey: pair.bob.signingKey)
		let (proposalMessage, ref) = (proposed.message, proposed.ref)
		guard case .privateMessage(let framedProposal) = proposalMessage else {
			Issue.record("expected a privateMessage-framed proposal")
			return
		}
		let verified = try alice.verify(provider, decryptingProposal: framedProposal)
		var aliceStore = MLS.RFC9420.ProposalStore()
		_ = try aliceStore.insert(verified, provider)
		let commitOut = try alice.committing(
			provider, proposals: [.reference(ref)], proposalStore: aliceStore,
			signingKey: pair.alice.signingKey, randomness: .generate(provider),
			lifetimeCheck: .unchecked,
			framing: .privateMessage)
		guard case .privateMessage(let privateCommit) = commitOut.output.message else {
			Issue.record("expected a privateMessage-framed commit")
			return
		}

		// Bob's store holds the referenced proposal under a stale epoch, so the
		// (authentically framed) commit is rejected AFTER its AEAD opened.
		var bobStore = MLS.RFC9420.ProposalStore()
		try bobStore.insertMigratedOwnUpdate(
			ref,
			MLS.RFC9420.StoredProposal(
				proposal: try #require(verified.proposal), sender: verified.sender,
				epoch: epoch + 7, groupID: verified.groupID))
		let validation = try bob.validate(
			provider, decryptingCommit: privateCommit, proposals: bobStore,
			psk: { _ in nil })
		switch consume validation {
		case .pending:
			Issue.record("expected .rejected (Bob's store lacks the reference)")
		case .rejected(let rejection):
			#expect(rejection.sender == aliceLeaf)
			#expect(rejection.epoch == epoch)
		case .unresolved:
			Issue.record("expected .rejected, got .unresolved")
		}

		// The consumption was kept on Bob's group: a replay is rejected.
		#expect(
			throws: MLS.RFC9420.GroupError.generationAlreadyConsumed(generation: 0)
		) {
			_ = try bob.validate(
				provider, decryptingCommit: privateCommit, proposals: bobStore,
				psk: { _ in nil })
		}
	}

	/// `unprotecting` an application message consumes and carries the epoch-bound
	/// attribution 2a added; the transition's group reflects the consumption.
	@Test("unprotecting carries epoch-bound attribution and consumes")
	func unprotectingApplicationMessage() throws {
		let provider = Self.provider
		let pair = try ConstructedRejectionTests.pair()
		var alice = pair.groupA
		let bob = pair.groupB
		let epoch = bob.context.epoch

		let message = try alice.protect(
			provider, applicationData: Data("hi".utf8),
			signingKey: pair.alice.signingKey)

		let transition = try bob.unprotecting(provider, message)
		#expect(transition.output.epoch == epoch)
		#expect(transition.output.sender == alice.myLeafIndex)
		let data = transition.output.applicationData
		#expect(data == Data("hi".utf8))

		// The transition's group has the consumption: replaying the same message
		// against it is rejected.
		var adopted = transition.group
		#expect(
			throws: MLS.RFC9420.GroupError.generationAlreadyConsumed(generation: 0)
		) {
			_ = try adopted.unprotect(provider, message: message)
		}
	}

	@Test("an application message that fails to open leaves the group unchanged")
	func refusedApplicationMessagesLeaveGroupUnchanged() throws {
		let provider = Self.provider
		let pair = try ProposalValidationTests.pair()
		var alice = pair.groupA
		var bob = pair.groupB
		let aliceKey = pair.alice.signingKey
		func message(_ text: String) throws -> MLS.RFC9420.PrivateMessage {
			try alice.protect(
				provider, applicationData: Data(text.utf8), signingKey: aliceKey)
		}
		let zero = try message("0")
		let one = try message("1")
		let two = try message("2")
		var forger = alice
		let badlySigned = try forger.protect(
			provider, applicationData: Data("3".utf8),
			signingKey: pair.bob.signingKey)
		let three = try message("3")

		_ = try bob.unprotect(provider, message: zero)
		_ = try bob.unprotect(provider, message: two)
		let before = try bob.makeSnapshot()

		var corrupted = one
		corrupted.ciphertext[corrupted.ciphertext.count - 1] ^= 0xFF
		#expect {
			_ = try bob.unprotect(provider, message: corrupted)
		} throws: {
			if case MLS.CryptoError.aeadOpenFailed = $0 { true } else { false }
		}
		#expect(try bob.makeSnapshot() == before)

		#expect {
			_ = try bob.unprotect(provider, message: badlySigned)
		} throws: {
			if case MLS.CryptoError.signatureVerificationFailed = $0 {
				true
			} else {
				false
			}
		}
		#expect(try bob.makeSnapshot() == before)

		#expect(throws: MLS.RFC9420.GroupError.generationAlreadyConsumed(generation: 2)) {
			_ = try bob.unprotect(provider, message: two)
		}
		#expect(try bob.makeSnapshot() == before)

		#expect(try bob.unprotect(provider, message: one).applicationData == Data("1".utf8))
		#expect(
			try bob.unprotect(provider, message: three).applicationData
				== Data("3".utf8))
	}

	@Test("unprotect refuses handshake messages without consuming them")
	func unprotectRefusesHandshakes() throws {
		let provider = Self.provider
		let pair = try ProposalValidationTests.pair()
		var alice = pair.groupA
		var bob = pair.groupB

		let proposalMessage = try alice.proposeUpdate(
			provider, signingKey: pair.alice.signingKey, framing: .privateMessage
		).message
		guard case .privateMessage(let proposal) = proposalMessage else {
			Issue.record("expected a privateMessage-framed proposal")
			return
		}
		#expect(throws: MLS.RFC9420.GroupError.wrongContentType(.proposal)) {
			_ = try bob.unprotect(provider, message: proposal)
		}
		_ = try bob.verify(provider, decryptingProposal: proposal)

		let sent = try alice.committing(
			provider, proposals: [], signingKey: pair.alice.signingKey,
			randomness: .generate(provider),
			lifetimeCheck: .unchecked, framing: .privateMessage)
		guard case .privateMessage(let commit) = sent.output.message else {
			Issue.record("expected a privateMessage-framed commit")
			return
		}
		#expect(throws: MLS.RFC9420.GroupError.wrongContentType(.commit)) {
			_ = try bob.unprotect(provider, message: commit)
		}
		_ = try bob.validate(
			provider, decryptingCommit: commit, proposals: .init(), psk: { _ in nil })
	}

	/// The receive-side twin of the §4 interleaving invariant: a private commit's
	/// consumption is applied at validation, and an application message consumed
	/// on the same group afterward must survive the epoch advance too — the
	/// delta reads no message-secret state, so `apply` composes onto the
	/// more-consumed group.
	@Test("consumption interleaved between validate and apply survives the advance")
	func interleavedConsumptionSurvives() throws {
		let provider = Self.provider
		let pair = try ConstructedRejectionTests.pair()
		var alice = pair.groupA
		var live = pair.groupB
		let baseEpoch = live.context.epoch

		let commitOut = try alice.committing(
			provider, proposals: [], signingKey: pair.alice.signingKey,
			randomness: .generate(provider),
			lifetimeCheck: .unchecked, framing: .privateMessage)
		guard case .privateMessage(let privateCommit) = commitOut.output.message else {
			Issue.record("expected a privateMessage-framed commit")
			return
		}

		let outcome = try live.validate(
			provider, decryptingCommit: privateCommit, proposals: .init(),
			psk: { _ in nil })
		guard case .pending(let pending) = outcome else {
			Issue.record("expected .pending")
			return
		}

		// Interleave: Alice sends an epoch-N application message; Bob consumes it
		// on the live group before applying the commit.
		let appMessage = try alice.protect(
			provider, applicationData: Data("interleaved".utf8),
			signingKey: pair.alice.signingKey)
		live = try live.unprotecting(provider, appMessage).group

		var advanced = try pending.apply(onto: live).group
		// Both consumptions survived: the epoch advanced, and a replay of the
		// application message is rejected from the retained epoch-N store.
		#expect(advanced.context.epoch == baseEpoch + 1)
		#expect(
			throws: MLS.RFC9420.GroupError.generationAlreadyConsumed(generation: 0)
		) {
			_ = try advanced.unprotect(provider, message: appMessage)
		}
	}

	/// `verify(decryptingProposal:)` consumes on the group in place and returns a
	/// `VerifiedProposal` for the store.
	@Test("verify(decryptingProposal:) private consumes and yields a VerifiedProposal")
	func verifyingPrivateProposal() throws {
		let provider = Self.provider
		let pair = try ProposalValidationTests.pair()
		var bob = pair.groupB
		var alice = pair.groupA

		let proposed = try bob.proposeUpdate(
			provider, signingKey: pair.bob.signingKey)
		let (proposalMessage, ref) = (proposed.message, proposed.ref)
		guard case .privateMessage(let framedProposal) = proposalMessage else {
			Issue.record("expected a privateMessage-framed proposal")
			return
		}

		let verified = try alice.verify(provider, decryptingProposal: framedProposal)
		var store = MLS.RFC9420.ProposalStore()
		let insertedRef = try store.insert(verified, provider)
		#expect(insertedRef == ref)

		// Alice's group consumed the generation: a replay is rejected.
		#expect(
			throws: MLS.RFC9420.GroupError.generationAlreadyConsumed(generation: 0)
		) {
			_ = try alice.verify(provider, decryptingProposal: framedProposal)
		}
	}

	@Test("a private commit cannot be opened again after the group applies it")
	func appliedPrivateCommitCannotBeReopened() throws {
		let provider = Self.provider
		let pair = try ConstructedRejectionTests.pair()
		let alice = pair.groupA
		var bob = pair.groupB

		let commitOut = try alice.committing(
			provider, proposals: [], signingKey: pair.alice.signingKey,
			randomness: .generate(provider),
			lifetimeCheck: .unchecked, framing: .privateMessage)
		guard case .privateMessage(let privateCommit) = commitOut.output.message else {
			Issue.record("expected a privateMessage-framed commit")
			return
		}

		let validation = try bob.validate(
			provider, decryptingCommit: privateCommit, proposals: .init(),
			psk: { _ in nil })
		guard case .pending(let pending) = validation else {
			Issue.record("expected .pending")
			return
		}
		let baseEpoch = bob.context.epoch
		bob = try pending.apply(onto: bob).group
		#expect(bob.context.epoch == baseEpoch + 1)
		// A dropped consumption would come back as `.rejected(wrongEpoch)`, so
		// only the thrown error shows the key was spent.
		#expect(
			throws: MLS.RFC9420.GroupError.generationAlreadyConsumed(generation: 0)
		) {
			_ = try bob.validate(
				provider, decryptingCommit: privateCommit, proposals: .init(),
				psk: { _ in nil })
		}
	}

	@Test("validate and verify refuse each other's messages and leave the group unchanged")
	func refusedContentTypeLeavesGroupUnchanged() throws {
		let provider = Self.provider
		let pair = try ProposalValidationTests.pair()
		var alice = pair.groupA
		var bob = pair.groupB

		let proposed = try alice.proposeUpdate(
			provider, signingKey: pair.alice.signingKey, framing: .privateMessage)
		guard case .privateMessage(let proposal) = proposed.message else {
			Issue.record("expected a privateMessage-framed proposal")
			return
		}
		let sent = try alice.committing(
			provider, proposals: [], signingKey: pair.alice.signingKey,
			randomness: .generate(provider),
			lifetimeCheck: .unchecked, framing: .privateMessage)
		guard case .privateMessage(let commit) = sent.output.message else {
			Issue.record("expected a privateMessage-framed commit")
			return
		}

		let before = try bob.makeSnapshot()
		#expect(throws: MLS.RFC9420.GroupError.wrongContentType(.proposal)) {
			_ = try bob.validate(
				provider, decryptingCommit: proposal, proposals: .init(),
				psk: { _ in nil })
		}
		#expect(throws: MLS.RFC9420.GroupError.wrongContentType(.commit)) {
			_ = try bob.verify(provider, decryptingProposal: commit)
		}
		#expect(try bob.makeSnapshot() == before)

		_ = try bob.verify(provider, decryptingProposal: proposal)
		_ = try bob.validate(
			provider, decryptingCommit: commit, proposals: .init(), psk: { _ in nil })
	}
}
