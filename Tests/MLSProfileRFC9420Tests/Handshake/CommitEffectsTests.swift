import Foundation
import MLSCodec
import MLSCrypto
import Testing

@testable import MLSProfileRFC9420

/// D18 slice 4b — the §5.3.1 membership/credential effects and eviction. A
/// commit reports, at the validate→apply seam, every member it added, removed,
/// or re-credentialed (§5.3.1: the app is the Authentication Service). A
/// commit that removes one of THIS device's local memberships evicts it —
/// partial (a survivor advances) or, when it removes the last one, a terminal
/// full eviction.
@Suite("Commit effects & eviction (D18 4b)")
struct CommitEffectsTests {
	static let provider = ConstructedRejectionTests.provider

	/// The effects a commit produced, read off `commit`'s pending (send side).
	static func effects(
		of sent: borrowing MLS.RFC9420.SentCommit
	) -> [MLS.RFC9420.CommitEffect] {
		sent.pending.effects.events
	}

	@Test("an Add reports `added` with the new member's presentation")
	func addedEffect() throws {
		let provider = Self.provider
		let alice = try SelfInteropTests.member("alice")
		let bob = try SelfInteropTests.member("bob")
		var groupA = try SelfInteropTests.createGroup(alice)
		let sent = try groupA.commit(
			provider, proposals: [.proposal(.add(bob.keyPackage))],
			signingKey: alice.signingKey, randomness: .generate(provider),
			lifetimeCheck: .unchecked)
		let expected = MLS.RFC9420.CredentialPresentation(
			credential: bob.keyPackage.leafNode.credential,
			signatureKey: bob.keyPackage.leafNode.signatureKey)
		#expect(
			Self.effects(of: sent).contains(
				.added(leaf: MLS.LeafIndex(value: 1), presentation: expected)))
	}

	@Test("a Remove reports `removed` for the removed leaf")
	func removedEffect() throws {
		let provider = Self.provider
		var t = try TrioFixture.trio()  // Alice(0), Bob(1), Carol(2)
		let carolLeaf = t.carolView.myLeafIndex
		let sent = try t.aliceView.commit(
			provider, proposals: [.proposal(.remove(carolLeaf))],
			signingKey: t.alice.signingKey, randomness: .generate(provider),
			lifetimeCheck: .unchecked)
		#expect(Self.effects(of: sent).contains(.removed(leaf: carolLeaf)))
	}

	@Test("an encryption-key-only Update reports `updated`, not `credentialReplaced`")
	func updatedEffect() throws {
		let provider = Self.provider
		var t = try TrioFixture.trio()
		let bobLeaf = t.bobView.myLeafIndex

		var bob = t.bobView
		let message = try bob.proposeUpdate(
			provider, signingKey: t.bob.signingKey, framing: .publicMessage
		).message
		guard case .publicMessage(let proposalMessage) = message else {
			Issue.record("expected a public proposal")
			return
		}
		let verified = try t.aliceView.verifying(provider, proposal: proposalMessage)
		var store = MLS.RFC9420.ProposalStore()
		let ref = try store.insert(verified, provider)
		let sent = try t.aliceView.commit(
			provider, proposals: [.reference(ref)], proposalStore: store,
			signingKey: t.alice.signingKey, randomness: .generate(provider),
			lifetimeCheck: .unchecked)
		let events = Self.effects(of: sent)
		#expect(events.contains(.updated(leaf: bobLeaf)))
		#expect(
			!events.contains {
				if case .credentialReplaced = $0 { true } else { false }
			})
	}

	@Test("a signature-key rotation reports `credentialReplaced` old→new")
	func credentialReplacedEffect() throws {
		let provider = Self.provider
		var t = try TrioFixture.trio()
		let bobLeaf = t.bobView.myLeafIndex

		let oldRecord = try #require(t.bobView.tree.leaf(at: bobLeaf))
		let oldLeaf = try MLS.RFC9420.LeafNode(mlsEncoded: oldRecord.encoded)
		let (newSigningKey, newSignatureKey) = try GroupMutationTests.signingKeyPair(
			provider)
		let (_, newEncryptionKey) = try provider.hpkeGenerateKeyPair()

		// A valid key-rotation Update: new signature key (the leaf self-signs with
		// it) and a fresh encryption key, keeping Bob's credential; framed by Bob
		// under his CURRENT key.
		var newLeaf = MLS.RFC9420.LeafNode(
			encryptionKey: newEncryptionKey, signatureKey: newSignatureKey,
			credential: oldLeaf.credential, capabilities: oldLeaf.capabilities,
			source: .update, extensions: oldLeaf.extensions, signature: Data())
		newLeaf.signature = try MLS.signWithLabel(
			provider, privateKey: newSigningKey, label: "LeafNodeTBS",
			content: try newLeaf.toBeSigned(
				placement: .inGroup(
					groupID: t.bobView.context.groupID, leafIndex: bobLeaf)))
		let content = MLS.RFC9420.FramedContent(
			groupID: t.bobView.context.groupID, epoch: t.bobView.context.epoch,
			sender: .member(bobLeaf), authenticatedData: Data(),
			content: .proposal(.update(newLeaf)))
		let proposalMessage = try MLS.RFC9420.protectPublic(
			provider, content: content, groupContext: t.bobView.context,
			confirmationTag: nil, signingKey: t.bob.signingKey,
			membershipKey: t.bobView.epoch.membershipKey)
		let verified = try t.aliceView.verifying(provider, proposal: proposalMessage)
		var store = MLS.RFC9420.ProposalStore()
		let ref = try store.insert(verified, provider)

		let sent = try t.aliceView.commit(
			provider, proposals: [.reference(ref)], proposalStore: store,
			signingKey: t.alice.signingKey, randomness: .generate(provider),
			lifetimeCheck: .unchecked)
		let old = MLS.RFC9420.CredentialPresentation(
			credential: oldLeaf.credential, signatureKey: oldLeaf.signatureKey)
		let new = MLS.RFC9420.CredentialPresentation(
			credential: oldLeaf.credential, signatureKey: newSignatureKey)
		#expect(
			Self.effects(of: sent).contains(
				.credentialReplaced(leaf: bobLeaf, old: old, new: new)))
	}

	@Test(
		"full eviction (public): validating reports terminal membershipRemoved; the eager shim throws"
	)
	func fullEvictionPublic() throws {
		let provider = Self.provider
		let t = try TrioFixture.trio()
		let bobLeaf = t.bobView.myLeafIndex  // Bob's own single-membership view

		var alice = t.aliceView
		let out = try alice.commitAndApply(
			provider, proposals: [.proposal(.remove(bobLeaf))],
			signingKey: t.alice.signingKey, randomness: .generate(provider),
			framing: .publicMessage)
		guard case .publicMessage(let removeCommit) = out.commit else {
			Issue.record("expected a public commit")
			return
		}

		let baseEpoch = t.bobView.context.epoch
		let pending = try t.bobView.validating(
			provider, commit: removeCommit, proposals: .init(), psk: { _ in nil })
		#expect(pending.effects.events.contains(.removed(leaf: bobLeaf)))
		#expect(
			pending.effects.events.contains(
				.membershipRemoved(
					leaf: bobLeaf, committer: t.aliceView.myLeafIndex)))
		let terminal = try pending.apply(onto: t.bobView).group
		#expect(terminal.context.epoch == baseEpoch)  // empty delta: no advance
		#expect(terminal.myLeafIndex == bobLeaf)

		#expect(throws: MLS.RFC9420.GroupError.removedFromGroup) {
			_ = try t.bobView.processing(
				provider, commit: removeCommit, proposals: .init(),
				psk: { _ in nil })
		}
	}

	@Test(
		"full eviction (private): the ratchet consumption is kept even though the commit is terminal"
	)
	func fullEvictionPrivateKeepsConsumption() throws {
		let provider = Self.provider
		let t = try TrioFixture.trio()
		let bobLeaf = t.bobView.myLeafIndex

		var alice = t.aliceView
		let out = try alice.commitAndApply(
			provider, proposals: [.proposal(.remove(bobLeaf))],
			signingKey: t.alice.signingKey, randomness: .generate(provider),
			framing: .privateMessage)
		guard case .privateMessage(let removeCommit) = out.commit else {
			Issue.record("expected a private commit")
			return
		}
		// `validate(decryptingCommit: PrivateMessage)` opens the frame (spending Alice's
		// handshake generation on Bob) BEFORE it sees the self-removal — Bob's
		// group carries that consumption.
		var consumed = t.bobView
		let validation = try consumed.validate(
			provider, decryptingCommit: removeCommit, proposals: .init(),
			psk: { _ in nil })
		switch consume validation {
		case .pending(let pending):
			#expect(pending.effects.events.contains(.removed(leaf: bobLeaf)))
			#expect(
				pending.effects.events.contains(
					.membershipRemoved(
						leaf: bobLeaf, committer: alice.myLeafIndex)))
			_ = try pending.apply(onto: consumed)
		case .rejected(let rejection):
			Issue.record("expected .pending, got .rejected: \(rejection.reason)")
			return
		case .unresolved:
			Issue.record("expected .pending, got .unresolved")
			return
		}
		// A replay of Alice's commit is rejected — the generation is spent.
		#expect(throws: MLS.RFC9420.GroupError.self) {
			_ = try consumed.validate(
				provider, decryptingCommit: removeCommit, proposals: .init(),
				psk: { _ in nil })
		}
	}

	@Test("a Remove and an Add refilling the same leaf report `removed` before `added`")
	func removeThenAddSameLeafOrder() throws {
		let provider = Self.provider
		var t = try TrioFixture.trio()  // Alice(0), Bob(1), Carol(2)
		let dave = try SelfInteropTests.member("dave")
		let bobLeaf = t.bobView.myLeafIndex

		// Carol commits Remove(Bob) + Add(Dave): §12.3 applies remove then add, so
		// Dave fills Bob's freed leaf 1. The effect stream MUST free the leaf before
		// refilling it, or an app replaying a leaf-indexed roster deletes Dave.
		let sent = try t.carolView.commit(
			provider,
			proposals: [.proposal(.remove(bobLeaf)), .proposal(.add(dave.keyPackage))],
			signingKey: t.carol.signingKey, randomness: .generate(provider),
			lifetimeCheck: .unchecked)
		let events = Self.effects(of: sent)
		let removedIndex = try #require(events.firstIndex(of: .removed(leaf: bobLeaf)))
		let addedIndex = try #require(
			events.firstIndex {
				if case .added(let leaf, _) = $0 { return leaf == bobLeaf }
				return false
			})
		#expect(removedIndex < addedIndex)
	}

}
