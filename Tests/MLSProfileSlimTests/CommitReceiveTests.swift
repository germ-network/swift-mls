import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import Testing

/// Receiving a commit: authenticity first, then -01 §9.5, and every rejection.
@Suite struct CommitReceiveTests {
	typealias Slim = MLS.Slim

	private struct Rejected: Error, Equatable {}

	private func framingRef(_ sent: Fixture.Sent) throws -> Slim.SignatureRef {
		guard case .publicMessage(let message) = sent.message,
			case .signatureRef(let ref) = message.auth.signature
		else { throw Fixture.Failure("not a public commit with a signature_ref") }
		return ref
	}

	/// `sent`'s carrier reduced to the framing signature.
	private func onlyFramingSignature(
		_ sent: Fixture.Sent, using provider: any MLS.CipherSuiteProvider
	) throws -> Slim.LargeObjectCarrier {
		let ref = try framingRef(sent)
		return Slim.LargeObjectCarrier(
			signatures: sent.carrier.signatures.filter {
				(try? Slim.SignatureRef.compute(for: $0, using: provider)) == ref
			})
	}

	private func leafRefs(_ leaf: Slim.LeafNode) -> Set<Slim.ReferenceID> {
		[
			Slim.ReferenceID(leaf.signatureKeyRef),
			Slim.ReferenceID(leaf.credentialRef),
			Slim.ReferenceID(leaf.signatureRef),
		]
	}

	private func rotation(_ alice: Fixture.Member) throws -> (
		MLS.NewSigningIdentity, MLS.SigningClosure
	) {
		let rotated = try Fixture.Signer(alice.signer.suite, identity: "alice-2")
		let provider = alice.provider
		return (
			MLS.NewSigningIdentity(
				credential: rotated.credential, signatureKey: rotated.publicKey),
			{ request in
				try provider.sign(
					privateKey: request.role == .framedContent
						? alice.signer.secretKey : rotated.secretKey,
					content: request.signContent)
			}
		)
	}

	@Test(
		"a receiver applying a peer's public or private commit reaches the committer's context and confirmation tag"
	)
	func receiverReachesCommittersEpoch() throws {
		for framing in [Slim.Envelope.clear, .encrypted] {
			let (alice, bob, a, b) = try Fixture.pair(framing: framing)
			let sent = try Fixture.commit(a, alice, framing: framing)
			let received = try Fixture.receive(b, bob, sent)
			guard case .applied(let effects) = received.result else {
				throw Fixture.Failure("not applied")
			}
			#expect(
				effects.events.contains(
					.epochAdvanced(
						from: 1, to: 2, committer: MLS.LeafIndex(value: 0)))
			)
			#expect(received.group.context == sent.after.context)
		}
	}

	@Test(
		"a private commit whose content has no framing signature is rejected with commitSignatureMissing"
	)
	func signatureAbsentPrivateCommitRejected() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let forged = try Fixture.privateForgery(
			try Fixture.commit(a, alice), alice, omitSignature: true)
		#expect(throws: Slim.WireRuleError.commitSignatureMissing) {
			try Fixture.receive(b, bob, forged.message, carrier: forged.carrier)
		}
	}

	@Test(
		"a commit whose framing signature does not verify is rejected")
	func badFramingSignatureRejected() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice)
		let garbage = Data(repeating: 1, count: 64)
		let publicForged = try Fixture.publicForgery(sent, alice) {
			$0.signatureBytes = garbage
		}
		#expect(throws: MLS.CryptoError.self) {
			try Fixture.receive(
				b, bob, publicForged.message, carrier: publicForged.carrier)
		}
		let privateForged = try Fixture.privateForgery(sent, alice) {
			$0.signatureBytes = garbage
		}
		#expect(throws: MLS.CryptoError.self) {
			try Fixture.receive(
				b, bob, privateForged.message, carrier: privateForged.carrier)
		}
	}

	@Test(
		"a public commit with a wrong membership tag is rejected without reporting unresolved references"
	)
	func badMembershipTagRejectedBeforeResolution() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(identity: "carol")
		let sent = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier,
			path: false)
		let forged = try Fixture.publicForgery(sent, alice) {
			$0.membershipTag = MLS.MembershipTag(
				Data(repeating: 0, count: alice.provider.hashSize))
		}
		#expect(throws: MLS.FramingError.membershipTagMismatch) {
			try Fixture.receive(
				b, bob, forged.message, carrier: Slim.LargeObjectCarrier())
		}
	}

	@Test(
		"a commit for another group or epoch is rejected")
	func wrongEpochOrGroupRejected() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice)
		let otherEpoch = try Fixture.publicForgery(sent, alice) { $0.framed.epoch = 5 }
		#expect(throws: MLS.GroupError.wrongEpoch(expected: 1, actual: 5)) {
			try Fixture.receive(b, bob, otherEpoch.message, carrier: otherEpoch.carrier)
		}
		let otherGroup = try Fixture.publicForgery(sent, alice) {
			$0.framed.groupID = Data("other".utf8)
		}
		#expect(throws: MLS.GroupError.wrongGroup) {
			try Fixture.receive(b, bob, otherGroup.message, carrier: otherGroup.carrier)
		}

		let privateSent = try Fixture.privateForgery(sent, alice)
		guard case .privateMessage(var message) = privateSent.message else {
			throw Fixture.Failure("not private")
		}
		message.epoch = 5
		#expect(throws: MLS.GroupError.wrongEpoch(expected: 1, actual: 5)) {
			try Fixture.receive(b, bob, .privateMessage(message), carrier: .init())
		}
		message.epoch = 1
		message.groupID = Data("other".utf8)
		#expect(throws: MLS.GroupError.wrongGroup) {
			try Fixture.receive(b, bob, .privateMessage(message), carrier: .init())
		}
	}

	@Test(
		"validating a proposal or application message throws notACommit")
	func nonCommitRejected() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice)
		let application = try Fixture.publicForgery(sent, alice) {
			$0.framed.content = .application(Data())
		}
		#expect(throws: MLS.GroupError.notACommit) {
			try Fixture.receive(
				b, bob, application.message, carrier: application.carrier)
		}
		for type in [MLS.ContentType.application, .proposal] {
			var sender = a
			let message = try Fixture.seal(
				&sender, alice, Data(repeating: 0, count: 8), type)
			#expect(throws: MLS.GroupError.notACommit) {
				try Fixture.receive(
					b, bob, .privateMessage(message), carrier: .init())
			}
		}
	}

	@Test(
		"a member validating its own private commit throws cannotDecryptOwnMessage")
	func ownPrivateCommitRejected() throws {
		let (alice, _, a, _) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice, framing: .encrypted)
		#expect(throws: MLS.GroupError.cannotDecryptOwnMessage) {
			try Fixture.receive(sent.before, alice, sent)
		}
	}

	@Test(
		"a commit from an external or blank-leaf sender is rejected")
	func nonMemberSenderRejected() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice)
		let external = try Fixture.publicForgery(sent, alice) {
			$0.framed.sender = .external(0)
		}
		#expect(throws: MLS.GroupError.unsupportedSender) {
			try Fixture.receive(b, bob, external.message, carrier: external.carrier)
		}
		let blank = try Fixture.publicForgery(sent, alice) {
			$0.framed.sender = .member(MLS.LeafIndex(value: 7))
		}
		#expect(throws: MLS.GroupError.blankSenderLeaf) {
			try Fixture.receive(b, bob, blank.message, carrier: blank.carrier)
		}
	}

	@Test(
		"a public commit whose signature_ref is not in the carrier throws UnresolvedReferences"
	)
	func unresolvedSignatureRefThrows() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice)
		let ref = try framingRef(sent)
		var carrier = sent.carrier
		carrier.signatures = carrier.signatures.filter {
			(try? Slim.SignatureRef.compute(for: $0, using: alice.provider)) != ref
		}
		#expect(throws: Slim.UnresolvedReferences(missing: [Slim.ReferenceID(ref)])) {
			try Fixture.receive(b, bob, sent.message, carrier: carrier)
		}
	}

	@Test(
		"a commit whose path leaf credential, signature key or signature is missing throws UnresolvedReferences"
	)
	func unresolvedPathLeafThrows() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let (identity, sign) = try rotation(alice)
		let sent = try Fixture.commit(a, alice, newIdentity: identity, sign: sign)
		let leaf = try #require(try Fixture.draft(of: sent).commit.path).leafNode
		var carrier = sent.carrier
		carrier.credentials = []
		carrier.signaturePublicKeys = []
		carrier.signatures = carrier.signatures.filter {
			(try? Slim.SignatureRef.compute(for: $0, using: alice.provider))
				!= leaf.signatureRef
		}
		#expect(throws: Slim.UnresolvedReferences(missing: leafRefs(leaf))) {
			try Fixture.receive(b, bob, sent.message, carrier: carrier)
		}
	}

	@Test(
		"a commit adding a KeyPackage whose objects are missing reports them unresolved")
	func unresolvedAddKeyPackageThrows() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(identity: "carol")
		let sent = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier,
			path: false)
		let carrier = try onlyFramingSignature(sent, using: alice.provider)
		#expect(
			throws: Slim.UnresolvedReferences(
				missing: leafRefs(carol.keyPackage.leafNode))
		) {
			try Fixture.receive(b, bob, sent.message, carrier: carrier)
		}
	}

	@Test(
		"a path commit without this member's ciphertext reports that ciphertext unresolved")
	func unresolvedCiphertextReported() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice)
		let ref = try #require(
			try Fixture.draft(of: sent).commit.path?.nodes.first?
				.encryptedPathSecretRefs.first)
		var carrier = sent.carrier
		carrier.hpkeCiphertexts = []
		#expect(throws: Slim.UnresolvedReferences(missing: [Slim.ReferenceID(ref)])) {
			try Fixture.receive(b, bob, sent.message, carrier: carrier)
		}

		let carol = try Fixture.member(identity: "carol")
		let adding = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier)
		let carolAt2 = try Fixture.join(carol, adding, at: 2)
		let next = try Fixture.commit(adding.after, alice)
		let nextRef = try #require(
			try Fixture.draft(of: next).commit.path?.nodes[1].encryptedPathSecretRefs[0]
		)
		var trimmed = next.carrier
		trimmed.hpkeCiphertexts = []
		#expect(throws: Slim.UnresolvedReferences(missing: [Slim.ReferenceID(nextRef)])) {
			try Fixture.receive(carolAt2, carol, next.message, carrier: trimmed)
		}

		let erin = try Fixture.member(identity: "erin")
		let frank = try Fixture.member(identity: "frank")
		let addErin = try Fixture.commit(
			a, alice, proposals: [Fixture.add(erin)], carrier: erin.carrier, path: false
		)
		let addFrank = try Fixture.commit(
			addErin.after, alice, proposals: [Fixture.add(frank)],
			carrier: frank.carrier,
			path: false)
		let frankAt3 = try Fixture.join(frank, addFrank, at: 3)
		let refresh = try Fixture.commit(addFrank.after, alice)
		let frankRef = try #require(
			try Fixture.draft(of: refresh).commit.path?.nodes[1]
				.encryptedPathSecretRefs[1])
		var frankTrimmed = refresh.carrier
		frankTrimmed.hpkeCiphertexts = []
		#expect(throws: Slim.UnresolvedReferences(missing: [Slim.ReferenceID(frankRef)])) {
			try Fixture.receive(frankAt3, frank, refresh.message, carrier: frankTrimmed)
		}
	}

	@Test(
		"an unresolved private commit spends its key, names the missing references, and validates from the held message after they arrive"
	)
	func unresolvedPrivateCommitIsRetryable() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(identity: "carol")
		let sent = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier,
			path: false,
			framing: .encrypted)
		var live = b
		let validation = try live.validate(
			bob.provider, commit: sent.message, carrier: Slim.LargeObjectCarrier(),
			lifetimeCheck: .unchecked)
		let received = try Fixture.outcome(validation, live)
		let held = try #require(received.unresolved)
		#expect(held.missing == leafRefs(carol.keyPackage.leafNode))
		#expect(held.sender == MLS.LeafIndex(value: 0))
		#expect(held.epoch == 1)

		#expect(throws: MLS.GroupError.generationAlreadyConsumed(generation: 0)) {
			try Fixture.receive(received.group, bob, sent)
		}
		let retried = try Fixture.outcome(
			try received.group.validating(
				bob.provider, held: held, carrier: sent.carrier,
				lifetimeCheck: .unchecked),
			received.group)
		#expect(try retried.applied.context == sent.after.context)
	}

	@Test(
		"a carrier object that does not hash to its reference is not used and leaves the reference unresolved"
	)
	func substitutedCarrierObjectUnresolved() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(identity: "carol")
		let sent = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier,
			path: false)
		var carrier = sent.carrier
		carrier.credentials = carrier.credentials.map {
			$0 == carol.signer.credential ? bob.signer.credential : $0
		}
		let missing = try Slim.ReferenceID(
			Slim.CredentialRef.compute(
				for: carol.signer.credential, using: alice.provider))
		#expect(throws: Slim.UnresolvedReferences(missing: [missing])) {
			try Fixture.receive(b, bob, sent.message, carrier: carrier)
		}
	}

	@Test(
		"a path node whose reference is not the committer's key is rejected: the parent hash no longer verifies"
	)
	func swappedPathReferenceRejected() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice)
		let forged = try Fixture.publicForgery(sent, alice) {
			var commit = $0.commit
			commit.path?.nodes[0].encryptionKeyRef = Slim.HPKEPublicKeyRef(
				Data(repeating: 5, count: alice.provider.hashSize))
			$0.commit = commit
		}
		let received = try Fixture.receive(b, bob, forged.message, carrier: forged.carrier)
		#expect(received.rejection as? MLS.TreeKEM.TreeError == .parentHashMismatch)
	}

	@Test(
		"an authentic commit with a wrong confirmation tag is rejected")
	func badConfirmationTagRejected() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice)
		let forged = try Fixture.publicForgery(sent, alice) {
			$0.confirmationTag = MLS.ConfirmationTag(
				Data(repeating: 0, count: alice.provider.hashSize))
		}
		let received = try Fixture.receive(b, bob, forged.message, carrier: forged.carrier)
		#expect(received.rejection as? MLS.GroupError == .confirmationTagMismatch)
		#expect(received.group.context == b.context)
	}

	@Test(
		"an authentic but invalid private commit returns rejected and keeps its generation spent"
	)
	func invalidPrivateCommitKeepsConsumption() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let forged = try Fixture.privateForgery(try Fixture.commit(a, alice), alice)
		let received = try Fixture.receive(b, bob, forged.message, carrier: forged.carrier)
		#expect(received.rejection as? MLS.GroupError == .confirmationTagMismatch)
		#expect(throws: MLS.GroupError.generationAlreadyConsumed(generation: 0)) {
			try Fixture.receive(
				received.group, bob, forged.message, carrier: forged.carrier)
		}
	}

	@Test(
		"a commit adding a KeyPackage whose leaf does not list slim_mls is rejected with slimMLSExtensionRequired, and committing one throws it"
	)
	func addWithoutSlimCapabilityRejected() throws {
		let suite = MLS.CipherSuite(id: 0x0001)
		let (alice, bob, a, b) = try Fixture.pair()
		let plain = try Fixture.member(
			suite, identity: "dave", capabilities: Fixture.capabilities(suite))
		#expect(throws: Slim.WireRuleError.slimMLSExtensionRequired) {
			try Fixture.commit(
				a, alice, proposals: [Fixture.add(plain)], carrier: plain.carrier,
				path: false)
		}
		let carol = try Fixture.member(identity: "carol")
		let sent = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier,
			path: false)
		let forged = try Fixture.publicForgery(sent, alice) {
			$0.commit = Slim.Commit(proposals: [Fixture.add(plain)], path: nil)
			$0.add(plain.carrier)
		}
		let received = try Fixture.receive(b, bob, forged.message, carrier: forged.carrier)
		#expect(received.rejection as? Slim.WireRuleError == .slimMLSExtensionRequired)
	}

	/// bob's Update proposal, framed and signed by him, whose leaf does not
	/// list slim_mls, verified by `receiver`.
	private func updateWithoutSlim(
		_ bob: Fixture.Member, from group: Slim.Group, verifiedBy receiver: Slim.Group,
		_ receiverMember: Fixture.Member
	) throws -> Slim.VerifiedProposal {
		let suite = bob.signer.suite
		let leaf = try Fixture.signedLeaf(
			bob.signer,
			placement: .inGroup(
				groupID: group.context.groupID, leafIndex: .init(value: 1)),
			capabilities: Fixture.capabilities(suite))
		let framed = Slim.FramedContent(
			groupID: group.context.groupID, epoch: group.context.epoch,
			sender: .member(.init(value: 1)), authenticatedData: Data(),
			content: .proposal(.update(leaf.leaf)))
		let sent = try Fixture.publicMessage(
			from: group, bob, framed, carrier: leaf.objects)
		var receiver = receiver
		let verification = try receiver.verify(
			receiverMember.provider, proposal: sent.message, carrier: sent.carrier)
		guard case .verified(let proposal) = verification else {
			throw Fixture.Failure("proposal not verified")
		}
		return proposal
	}

	@Test(
		"a by-reference Update whose leaf does not list slim_mls throws slimMLSExtensionRequired when committed and is rejected at the receiver"
	)
	func updateWithoutSlimCapabilityRejected() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let atAlice = try updateWithoutSlim(bob, from: b, verifiedBy: a, alice)
		#expect(throws: Slim.WireRuleError.slimMLSExtensionRequired) {
			try Fixture.commit(
				a, alice, proposals: [.reference(atAlice.ref)],
				verifiedProposals: [atAlice])
		}
		let atBob = try updateWithoutSlim(bob, from: b, verifiedBy: b, bob)
		let forged = try Fixture.publicForgery(try Fixture.commit(a, alice), alice) {
			var commit = $0.commit
			commit.proposals = [.reference(atBob.ref)]
			$0.commit = commit
		}
		let received = try Fixture.receive(
			b, bob, forged.message, carrier: forged.carrier, verifiedProposals: [atBob])
		#expect(received.rejection as? Slim.WireRuleError == .slimMLSExtensionRequired)
	}

	@Test(
		"a commit whose path leaf does not list slim_mls is rejected with slimMLSExtensionRequired"
	)
	func pathLeafWithoutSlimCapabilityRejected() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice)
		let original = try #require(try Fixture.draft(of: sent).commit.path).leafNode
		let leaf = try Fixture.signedLeaf(
			alice.signer, source: original.source,
			placement: .inGroup(
				groupID: a.context.groupID, leafIndex: .init(value: 0)),
			capabilities: Fixture.capabilities(alice.signer.suite))
		let forged = try Fixture.publicForgery(sent, alice) {
			var commit = $0.commit
			commit.path?.leafNode = leaf.leaf
			$0.commit = commit
			$0.add(leaf.objects)
		}
		let received = try Fixture.receive(b, bob, forged.message, carrier: forged.carrier)
		#expect(received.rejection as? Slim.WireRuleError == .slimMLSExtensionRequired)
	}

	@Test(
		"a GroupContextExtensions proposal that drops slim_mls is rejected with slimMLSExtensionRequired at the receiver and throws at the committer"
	)
	func extensionsDroppingSlimRejected() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let dropping = Slim.ProposalOrRef.proposal(.groupContextExtensions([]))
		#expect(throws: Slim.WireRuleError.slimMLSExtensionRequired) {
			try Fixture.commit(a, alice, proposals: [dropping])
		}
		let forged = try Fixture.publicForgery(try Fixture.commit(a, alice), alice) {
			var commit = $0.commit
			commit.proposals = [dropping]
			$0.commit = commit
		}
		let received = try Fixture.receive(b, bob, forged.message, carrier: forged.carrier)
		#expect(received.rejection as? Slim.WireRuleError == .slimMLSExtensionRequired)
	}

	@Test(
		"a commit processes when the carrier omits path HPKE public keys")
	func pathKeysNotRequired() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice)
		var carrier = sent.carrier
		carrier.hpkePublicKeys = []
		let received = try Fixture.receive(b, bob, sent, carrier: carrier).applied
		#expect(received.context == sent.after.context)
		let leafRef = try #require(try Fixture.draft(of: sent).commit.path).leafNode
			.encryptionKeyRef
		#expect(received.unresolvedEncryptionKeys == [Slim.ReferenceID(leafRef)])
	}

	@Test(
		"a member applying its own removal gets membershipRemoved and an unchanged group")
	func removedMemberSeesOwnRemoval() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(identity: "carol")
		let adding = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier)
		let bobAt2 = try Fixture.receive(b, bob, adding).applied
		let removing = try Fixture.commit(
			adding.after, alice,
			proposals: [.proposal(.remove(MLS.LeafIndex(value: 1)))],
			framing: .encrypted)
		let received = try Fixture.receive(bobAt2, bob, removing)
		guard case .applied(let effects) = received.result else {
			throw Fixture.Failure("not applied")
		}
		#expect(
			effects.events.contains(
				.membershipRemoved(
					leaf: MLS.LeafIndex(value: 1),
					committer: MLS.LeafIndex(value: 0))))
		#expect(received.group.context == bobAt2.context)
		#expect(received.group.epoch == bobAt2.epoch)
	}

	@Test(
		"the group's post-commit check rejects a commit after its confirmation tag verifies, on a fresh receive and on a held retry"
	)
	func postCommitCheckRejects() throws {
		let check: Slim.Group.StateCheck = { context, _ in
			if context.epoch == 2 { throw Rejected() }
		}
		let (alice, bob, a, b) = try Fixture.pair(postCommitCheck: check)
		let fresh = try Fixture.receive(b, bob, try Fixture.commit(a, alice))
		#expect(fresh.rejection is Rejected)

		let carol = try Fixture.member(identity: "carol")
		let sent = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier,
			path: false,
			framing: .encrypted)
		let first = try Fixture.receive(
			b, bob, sent.message, carrier: Slim.LargeObjectCarrier())
		let held = try #require(first.unresolved)
		let retried = try Fixture.outcome(
			try first.group.validating(
				bob.provider, held: held, carrier: sent.carrier,
				lifetimeCheck: .unchecked),
			first.group)
		#expect(retried.rejection is Rejected)
	}

	@Test(
		"applying a pending commit onto a group that moved on throws staleBase")
	func staleBaseOnApply() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(identity: "carol")
		let sent = try Fixture.commit(a, alice)
		let other = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier,
			path: false)
		let moved = try Fixture.receive(b, bob, other).applied
		var receiver = b
		let validation = try receiver.validate(
			bob.provider, commit: sent.message, carrier: sent.carrier,
			lifetimeCheck: .unchecked)
		switch consume validation {
		case .pending(let pending):
			do {
				_ = try pending.apply(onto: moved)
				Issue.record("applied onto a group that moved on")
			} catch {
				#expect(error as? MLS.GroupError == .staleBase)
			}
		default: Issue.record("not pending")
		}
	}

	@Test(
		"after validating a private commit, the committer's next handshake message opens at a peer, and one re-sealed from the old group value is rejected as a consumed generation"
	)
	func privateCommitSpendsHandshakeGeneration() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let first = try Fixture.commit(a, alice, framing: .encrypted)
		let resealed = try Fixture.commit(a, alice, framing: .encrypted)
		let second = try Fixture.commit(first.before, alice, framing: .encrypted)

		var spent = b
		_ = try spent.validate(
			bob.provider, commit: first.message, carrier: first.carrier,
			lifetimeCheck: .unchecked)
		#expect(throws: MLS.GroupError.generationAlreadyConsumed(generation: 0)) {
			try Fixture.receive(spent, bob, resealed)
		}
		#expect(
			try Fixture.receive(spent, bob, second).applied.context
				== second.after.context)
	}

	@Test(
		"a public commit with a wrong-length reference throws invalid, not unresolved, before its signature_ref is verified, and nothing is spent"
	)
	func invalidReferenceInPublicCommitThrows() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice)
		let short = Data(repeating: 5, count: 3)
		let forged = try Fixture.publicForgery(sent, alice) {
			var commit = $0.commit
			commit.path?.nodes[0].encryptionKeyRef = Slim.HPKEPublicKeyRef(short)
			$0.commit = commit
			$0.signatureBytes = Data(repeating: 1, count: 64)
		}
		let hashSize = alice.provider.hashSize
		#expect(throws: Slim.InvalidReference.lengthMismatch(expected: hashSize, actual: 3))
		{
			try Fixture.receive(b, bob, forged.message, carrier: forged.carrier)
		}
	}

	@Test(
		"a private commit with a wrong-length reference returns rejected with its generation spent"
	)
	func invalidReferenceInPrivateCommitRejected() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice)
		let forged = try Fixture.privateForgery(sent, alice) {
			var commit = $0.commit
			commit.path?.nodes[0].encryptionKeyRef = Slim.HPKEPublicKeyRef(
				Data(repeating: 5, count: 3))
			$0.commit = commit
		}
		let received = try Fixture.receive(b, bob, forged.message, carrier: forged.carrier)
		#expect(
			received.rejection as? Slim.InvalidReference
				== .lengthMismatch(expected: alice.provider.hashSize, actual: 3))
		#expect(throws: MLS.GroupError.generationAlreadyConsumed(generation: 0)) {
			try Fixture.receive(
				received.group, bob, forged.message, carrier: forged.carrier)
		}
	}

	@Test(
		"retrying a held message on another epoch or group throws wrongEpoch or wrongGroup, and a held proposal passed as a commit throws notACommit"
	)
	func heldMessageBoundToItsGroupAndEpoch() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(identity: "carol")
		let sent = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier,
			path: false,
			framing: .encrypted)
		let first = try Fixture.receive(
			b, bob, sent.message, carrier: Slim.LargeObjectCarrier())
		let held = try #require(first.unresolved)

		let moved = try Fixture.receive(b, bob, try Fixture.commit(a, alice)).applied
		#expect(throws: MLS.GroupError.wrongEpoch(expected: 2, actual: 1)) {
			try moved.validating(
				bob.provider, held: held, carrier: sent.carrier,
				lifetimeCheck: .unchecked)
		}
		let other = try Fixture.pair(groupID: Data("other".utf8))
		#expect(throws: MLS.GroupError.wrongGroup) {
			try other.b.validating(
				bob.provider, held: held, carrier: sent.carrier,
				lifetimeCheck: .unchecked)
		}
	}

	@Test(
		"a member that only receives commits can hand a joiner every credential, signature key and signature of the current tree, and drops those of removed leaves"
	)
	func receiverKeepsTreeObjects() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(identity: "carol")
		let dave = try Fixture.member(identity: "dave")
		let addingCarol = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier)
		let bobAt2 = try Fixture.receive(b, bob, addingCarol).applied
		let addingDave = try Fixture.commit(
			addingCarol.after, alice, proposals: [Fixture.add(dave)],
			carrier: dave.carrier)
		let bobAt3 = try Fixture.receive(bobAt2, bob, addingDave).applied

		let joined = try Fixture.join(
			dave, addingDave, at: 3, carrier: bobAt3.treeObjects())
		#expect(joined.roster == addingDave.after.roster)

		let removing = try Fixture.commit(
			addingDave.after, alice,
			proposals: [.proposal(.remove(MLS.LeafIndex(value: 2)))])
		let objects = try Fixture.receive(bobAt3, bob, removing).applied.treeObjects()
		#expect(!objects.credentials.contains(carol.signer.credential))
		#expect(!objects.signaturePublicKeys.contains(carol.signer.publicKey))
		let kept = try objects.signatures.map {
			try Slim.SignatureRef.compute(for: $0, using: alice.provider)
		}
		#expect(!kept.contains(carol.keyPackage.leafNode.signatureRef))
		#expect(kept.contains(dave.keyPackage.leafNode.signatureRef))
	}

	@Test(
		"receiving a public handshake message, or refusing a private one, leaves the group unchanged"
	)
	func messagesThatSpendNothingLeaveGroupUnchanged() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		var receiver = b
		let before = try receiver.makeSnapshot()

		let publicCommit = try Fixture.commit(a, alice)
		let validation = try receiver.validate(
			bob.provider, commit: publicCommit.message, carrier: publicCommit.carrier,
			lifetimeCheck: .unchecked)
		guard case .pending = consume validation else {
			throw Fixture.Failure("public commit not pending")
		}
		#expect(try receiver.makeSnapshot() == before)

		let publicProposal = try a.proposing(
			alice.provider, .remove(MLS.LeafIndex(value: 1)), sign: alice.sign,
			framing: .clear
		).output
		let verification = try receiver.verify(
			bob.provider, proposal: publicProposal.message,
			carrier: publicProposal.carrier)
		guard case .verified = verification else {
			throw Fixture.Failure("public proposal not verified")
		}
		#expect(try receiver.makeSnapshot() == before)

		let privateProposal = try a.proposing(
			alice.provider, .remove(MLS.LeafIndex(value: 1)), sign: alice.sign,
			framing: .encrypted
		).output
		#expect(throws: MLS.GroupError.notACommit) {
			_ = try receiver.validate(
				bob.provider, commit: privateProposal.message,
				carrier: privateProposal.carrier, lifetimeCheck: .unchecked)
		}
		#expect(try receiver.makeSnapshot() == before)

		let privateCommit = try Fixture.commit(a, alice, framing: .encrypted)
		#expect(throws: MLS.GroupError.notAProposal) {
			_ = try receiver.verify(
				bob.provider, proposal: privateCommit.message,
				carrier: privateCommit.carrier)
		}
		#expect(try receiver.makeSnapshot() == before)

		let opened = try receiver.validate(
			bob.provider, commit: privateCommit.message,
			carrier: privateCommit.carrier, lifetimeCheck: .unchecked)
		guard case .pending = consume opened else {
			throw Fixture.Failure("private commit not pending")
		}
	}
}
