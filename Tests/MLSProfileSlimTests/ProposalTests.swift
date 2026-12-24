import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import Testing

@testable import MLSProfileSlim

/// Standalone proposals and commits by reference.
@Suite struct ProposalTests {
	typealias Slim = MLS.Slim

	private func verified(_ verification: Slim.ProposalVerification) throws
		-> Slim.VerifiedProposal
	{
		guard case .verified(let proposal) = verification else {
			throw Fixture.Failure("proposal not verified")
		}
		return proposal
	}

	private func receive(
		_ group: inout Slim.Group, _ member: Fixture.Member, _ sent: Slim.SentProposal
	) throws -> Slim.VerifiedProposal {
		if case .publicMessage(let message) = sent.message {
			return try group.verifying(
				member.provider, proposal: message, carrier: sent.carrier)
		}
		return try verified(
			group.verify(
				member.provider, decryptingProposal: try sent.message.asPrivate,
				carrier: sent.carrier))
	}

	/// bob's Update by reference, committed by alice in a three-member group.
	private struct Updated {
		let alice: Fixture.Member
		let bob: Fixture.Member
		let carol: Fixture.Member
		let aliceAt2: Slim.Group
		let bobAt2: Slim.Group
		let carolAt2: Slim.Group
		let proposed: Slim.SentProposal
		let bobProposing: Slim.Group
		let commit: Fixture.Sent
	}

	private func updateScenario() throws -> Updated {
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(identity: "carol")
		let adding = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier)
		let bobAt2 = try Fixture.receive(b, bob, adding).applied
		let carolAt2 = try Fixture.join(carol, adding, at: 2)
		let keys = try bob.provider.hpkeGenerateKeyPair()
		let transition = try bobAt2.proposingUpdate(
			bob.provider, encryptionKey: keys, sign: bob.sign, framing: .clear)
		let proposed = transition.output
		let seen = try adding.after.verifying(
			alice.provider, proposal: try proposed.message.asPublic,
			carrier: proposed.carrier)
		let commit = try Fixture.commit(
			adding.after, alice, proposals: [.reference(seen.ref)],
			verifiedProposals: [seen])
		return Updated(
			alice: alice, bob: bob, carol: carol, aliceAt2: adding.after,
			bobAt2: bobAt2,
			carolAt2: carolAt2, proposed: proposed, bobProposing: transition.group,
			commit: commit)
	}

	@Test(
		"a received proposal verifies and its ref equals the sender's")
	func proposalVerifiesAndRefMatches() throws {
		for framing in [Slim.Envelope.clear, .encrypted] {
			let (alice, bob, a, b) = try Fixture.pair()
			let proposal = Slim.Proposal.remove(MLS.LeafIndex(value: 1))
			let sent = try a.proposing(
				alice.provider, proposal, sign: alice.sign, framing: framing
			).output
			var receiver = b
			let seen = try receive(&receiver, bob, sent)
			#expect(seen.ref == sent.verified.ref)
			#expect(seen.sender == MLS.LeafIndex(value: 0))
			#expect(seen.epoch == 1)
			#expect(seen.proposal == proposal)
			if framing == .encrypted {
				#expect(
					throws: MLS.GroupError.generationAlreadyConsumed(
						generation: 0)
				) {
					try receive(&receiver, bob, sent)
				}
			}
		}
	}

	@Test(
		"an Update proposal committed by reference replaces the sender's leaf at every member"
	)
	func updateProposalByReferenceLifecycle() throws {
		let scenario = try updateScenario()
		let seenByCarol = try scenario.carolAt2.verifying(
			scenario.carol.provider,
			proposal: try scenario.proposed.message.asPublic,
			carrier: scenario.proposed.carrier)
		let bobAt3 = try Fixture.receive(
			scenario.bobProposing, scenario.bob, scenario.commit.message,
			carrier: scenario.commit.carrier,
			verifiedProposals: [scenario.proposed.verified]
		).applied
		let carolAt3 = try Fixture.receive(
			scenario.carolAt2, scenario.carol, scenario.commit.message,
			carrier: scenario.commit.carrier, verifiedProposals: [seenByCarol]
		).applied
		#expect(bobAt3.context == scenario.commit.after.context)
		#expect(carolAt3.context == scenario.commit.after.context)

		let reply = try Fixture.commit(bobAt3, scenario.bob)
		let aliceAt4 = try Fixture.receive(scenario.commit.after, scenario.alice, reply)
			.applied
		#expect(aliceAt4.context == reply.after.context)
	}

	@Test(
		"after an Update by reference, the committer's next path commit needs no fetch")
	func pathCommitAfterUpdateByReference() throws {
		let scenario = try updateScenario()
		#expect(scenario.commit.after.unresolvedEncryptionKeys.isEmpty)
		let next = try Fixture.commit(scenario.commit.after, scenario.alice)
		#expect(next.after.epoch == 4)
	}

	@Test(
		"proposing an Update, ReInit or ExternalInit directly throws")
	func proposingRejectsUnsendableProposals() throws {
		let (alice, bob, a, _) = try Fixture.pair()
		#expect(throws: MLS.GroupError.migratedUpdateHasNoPendingSecret) {
			try a.proposing(
				alice.provider, .update(bob.keyPackage.leafNode), sign: alice.sign)
		}
		#expect(throws: MLS.GroupError.unsupportedReInit) {
			try a.proposing(
				alice.provider,
				.reInit(
					MLS.ReInitProposal(
						groupID: Data(), version: .mls10,
						cipherSuite: alice.signer.suite,
						extensions: [])), sign: alice.sign)
		}
		#expect(throws: MLS.GroupError.externalInitInRegularCommit) {
			try a.proposing(
				alice.provider,
				.externalInit(MLS.ExternalInitProposal(kemOutput: Data())),
				sign: alice.sign)
		}
	}

	@Test(
		"a commit naming a proposal ref absent from verifiedProposals is refused, or held when private"
	)
	func unknownReferenceRejected() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let unknownRef = MLS.HashReference(
			Data(repeating: 3, count: alice.provider.hashSize))
		let unknown = Slim.ProposalOrRef.reference(unknownRef)
		#expect(throws: MLS.GroupError.unknownProposalReference) {
			try Fixture.commit(a, alice, proposals: [unknown])
		}
		let sent = try Fixture.commit(a, alice)
		let publicForged = try Fixture.publicForgery(sent, alice) {
			var commit = $0.commit
			commit.proposals = [unknown]
			$0.commit = commit
		}
		#expect(throws: MLS.GroupError.unknownProposalReference) {
			try Fixture.receive(
				b, bob, publicForged.message, carrier: publicForged.carrier)
		}
		let privateForged = try Fixture.privateForgery(sent, alice) {
			var commit = $0.commit
			commit.proposals = [unknown]
			$0.commit = commit
		}
		let received = try Fixture.receive(
			b, bob, privateForged.message, carrier: privateForged.carrier)
		#expect(received.unresolved?.missingProposals == [unknownRef])
	}

	@Test(
		"a proposal with a bad framing signature is rejected")
	func proposalSignatureRejected() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let garbage = Data(repeating: 1, count: 64)
		let framed = Slim.FramedContent(
			groupID: a.context.groupID, epoch: 1,
			sender: .member(MLS.LeafIndex(value: 0)),
			authenticatedData: Data(),
			content: .proposal(.remove(MLS.LeafIndex(value: 1))))
		let publicForged = try Fixture.publicMessage(
			from: a, alice, framed, signatureBytes: garbage)
		var receiver = b
		#expect(throws: MLS.CryptoError.self) {
			try receiver.verifying(
				bob.provider, proposal: try publicForged.message.asPublic,
				carrier: publicForged.carrier)
		}
		var sender = a
		let body = try Slim.PrivateMessageContent(
			content: framed.content,
			auth: Slim.FramedContentAuthData(
				signature: .signature(Slim.Signature(garbage)), confirmationTag: nil
			)
		).encode(paddingLength: 0)
		let message = try Fixture.seal(&sender, alice, body, .proposal)
		#expect(throws: MLS.CryptoError.self) {
			try receiver.verify(
				bob.provider, decryptingProposal: message, carrier: .init())
		}
	}

	@Test(
		"verifying a commit or application message throws notAProposal")
	func verifyingRejectsNonProposal() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		var receiver = b
		let publicCommit = try Fixture.commit(a, alice)
		#expect(throws: MLS.GroupError.notAProposal) {
			try receiver.verifying(
				bob.provider, proposal: try publicCommit.message.asPublic,
				carrier: publicCommit.carrier)
		}
		let privateCommit = try Fixture.commit(a, alice, framing: .encrypted)
		#expect(throws: MLS.GroupError.notAProposal) {
			try receiver.verify(
				bob.provider,
				decryptingProposal: try privateCommit.message.asPrivate,
				carrier: privateCommit.carrier)
		}
		var sender = a
		let application = try sender.protect(
			alice.provider, applicationData: Data("x".utf8), sign: alice.sign)
		#expect(throws: MLS.GroupError.notAProposal) {
			try receiver.verify(
				bob.provider, decryptingProposal: application,
				carrier: .init())
		}
	}

	@Test(
		"an unresolved private proposal spends its key and verifies from the held message after the objects arrive"
	)
	func unresolvedPrivateProposalIsRetryable() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(identity: "carol")
		let sent = try a.proposing(
			alice.provider, .add(carol.keyPackage), carrier: carol.carrier,
			sign: alice.sign, framing: .encrypted
		).output
		var live = b
		let verification = try live.verify(
			bob.provider, decryptingProposal: try sent.message.asPrivate)
		guard case .unresolved(let held) = verification else {
			throw Fixture.Failure("not unresolved")
		}
		let leaf = carol.keyPackage.leafNode
		#expect(
			held.missing == [
				Slim.ReferenceID(leaf.signatureKeyRef),
				Slim.ReferenceID(leaf.credentialRef),
				Slim.ReferenceID(leaf.signatureRef),
			])
		#expect(throws: MLS.GroupError.generationAlreadyConsumed(generation: 0)) {
			try live.verify(
				bob.provider, decryptingProposal: try sent.message.asPrivate)
		}
		let retried = try verified(
			live.verifying(bob.provider, held: held, carrier: sent.carrier))
		#expect(retried.ref == sent.verified.ref)

		let commit = try Fixture.commit(a, alice, framing: .encrypted)
		let heldCommit = try #require(
			try Fixture.receive(
				b, bob, commit.message, carrier: Slim.LargeObjectCarrier()
			).unresolved)
		#expect(throws: MLS.GroupError.notAProposal) {
			try b.verifying(bob.provider, held: heldCommit, carrier: commit.carrier)
		}
		#expect(throws: MLS.GroupError.notACommit) {
			try b.validating(
				bob.provider, held: held, carrier: sent.carrier)
		}

		var other = live
		other.core.context.confirmedTranscriptHash.append(0x01)
		#expect(throws: MLS.GroupError.staleBase) {
			try other.verifying(bob.provider, held: held, carrier: sent.carrier)
		}
	}

	private static let customType = MLS.ProposalType(rawValue: 0xF001)
	private static let body = Data([0xDE, 0xAD, 0xBE, 0xEF])

	private func customMembers(
		_ names: String...
	) throws -> [Fixture.Member] {
		try names.map {
			try Fixture.member(
				identity: $0,
				capabilities: Fixture.capabilities(
					.init(id: 0x0001),
					extensions: [
						Fixture.appDataDictionaryType,
						MLS.Slim.Draft01.ExtensionType.slimMLS,
					], proposals: [Self.customType]))
		}
	}

	@Test("a custom proposal type round-trips as type and opaque body")
	func customProposalRoundTrips() throws {
		let proposal = Slim.Proposal.custom(type: Self.customType, body: Self.body)
		let bytes = try proposal.mlsEncoded()
		#expect(bytes == Data([0xF0, 0x01, 0x04]) + Self.body)
		let decoded = try Slim.Proposal(mlsEncoded: bytes)
		#expect(decoded == proposal)
		#expect(try decoded.mlsEncoded() == bytes)
		#expect(decoded.proposalType == Self.customType)
	}

	@Test("proposal type 0 is rejected on decode")
	func reservedProposalTypeRejected() throws {
		#expect(throws: MLS.WireError.unknownProposalType(0)) {
			_ = try Slim.Proposal(mlsEncoded: Data([0x00, 0x00, 0x00]))
		}
	}

	@Test("a custom proposal whose type has a typed arm, or is 0, fails to encode")
	func customProposalWithTypedTypeFailsToEncode() throws {
		for raw: UInt16 in [0x0000, 0x0001, 0x0007, 0x0008] {
			for type in [MLS.ProposalType(rawValue: raw), .unknown(raw)] {
				let proposal = Slim.Proposal.custom(type: type, body: Self.body)
				#expect(throws: MLS.WireError.unknownProposalType(raw)) {
					_ = try proposal.mlsEncoded()
				}
			}
		}
	}

	@Test("custom types round-trip byte-exact; a truncated or non-minimal body is rejected")
	func customProposalEdgeBodies() throws {
		for raw: UInt16 in [0x0009, 0x0A0A, 0xF001, 0xFFFF] {
			let proposal = Slim.Proposal.custom(
				type: MLS.ProposalType(rawValue: raw), body: Self.body)
			let bytes = try proposal.mlsEncoded()
			#expect(try Slim.Proposal(mlsEncoded: bytes) == proposal)
		}
		for bytes: [UInt8] in [
			[0xF0, 0x01, 0x05, 0xDE, 0xAD, 0xBE, 0xEF], [0xF0, 0x01, 0x40, 0x01, 0xAA],
			[0xF0, 0x01, 0x04, 0xDE, 0xAD, 0xBE, 0xEF, 0x00],
		] {
			#expect(throws: (any Error).self) {
				_ = try Slim.Proposal(mlsEncoded: Data(bytes))
			}
		}
	}

	@Test("a classifier-recognized custom add adds its KeyPackage's leaf")
	func customProposalClassifiedAsAdd() throws {
		let classifier = Slim.CustomProposalClassifier { type, body in
			type == Self.customType ? .add(try Slim.KeyPackage(mlsEncoded: body)) : nil
		}
		let members = try customMembers("alice", "bob", "carol")
		let (alice, bob, carol) = (members[0], members[1], members[2])
		func custom(_ member: Fixture.Member) throws -> Slim.ProposalOrRef {
			.proposal(
				.custom(
					type: Self.customType,
					body: try member.keyPackage.mlsEncoded()))
		}
		let first = try Fixture.commit(
			try alice.create(classifier: classifier), alice,
			proposals: [try custom(bob)], carrier: bob.carrier, path: false)
		#expect(first.after.roster.count == 2)
		let bobAt1 = try Fixture.join(bob, first, at: 1, classifier: classifier)
		let second = try Fixture.commit(
			first.after, alice, proposals: [try custom(carol)], carrier: carol.carrier)
		#expect(
			second.effects.events.contains {
				if case .added(leaf: MLS.LeafIndex(value: 2), _) = $0 {
					return true
				}
				return false
			})
		let bobAt2 = try Fixture.receive(bobAt1, bob, second).applied
		#expect(bobAt2.roster.count == 3)
	}

	@Test("an unclassified custom proposal is reported in the commit effects")
	func opaqueCustomProposalSurfacesInEffects() throws {
		let members = try customMembers("alice", "bob")
		let (alice, bob) = (members[0], members[1])
		let first = try Fixture.commit(
			try alice.create(), alice, proposals: [Fixture.add(bob)],
			carrier: bob.carrier, path: false)
		let bobAt1 = try Fixture.join(bob, first, at: 1)
		let second = try Fixture.commit(
			first.after, alice,
			proposals: [.proposal(.custom(type: Self.customType, body: Self.body))])
		let expected = MLS.CommitEffect.customProposal(
			type: Self.customType, body: Self.body)
		#expect(second.effects.events.contains(expected))
		let received = try Fixture.receive(bobAt1, bob, second)
		guard case .applied(let effects) = received.result else {
			throw Fixture.Failure("custom proposal commit was not applied")
		}
		#expect(effects.events.contains(expected))
		#expect(received.group.roster.count == 2)
	}

	@Test(
		"committing or validating with a verified proposal from an earlier epoch or another group throws referencedProposalWrongEpoch or wrongGroup"
	)
	func staleProposalReferenceRejected() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let proposal = try a.proposing(
			alice.provider, .remove(MLS.LeafIndex(value: 1)), sign: alice.sign,
			framing: .clear
		).output
		let stale = proposal.verified
		let at2 = try Fixture.commit(a, alice)
		let bobAt2 = try Fixture.receive(b, bob, at2).applied
		#expect(throws: MLS.GroupError.referencedProposalWrongEpoch(expected: 2, actual: 1))
		{
			try Fixture.commit(
				at2.after, alice, proposals: [.reference(stale.ref)],
				verifiedProposals: [stale])
		}
		let sent = try Fixture.commit(at2.after, alice)
		let forged = try Fixture.publicForgery(sent, alice) {
			var commit = $0.commit
			commit.proposals = [.reference(stale.ref)]
			$0.commit = commit
		}
		#expect(throws: MLS.GroupError.referencedProposalWrongEpoch(expected: 2, actual: 1))
		{
			try Fixture.receive(
				bobAt2, bob, forged.message, carrier: forged.carrier,
				verifiedProposals: [stale])
		}

		let other = try Fixture.pair(groupID: Data("other".utf8))
		let foreign = try other.a.proposing(
			other.alice.provider, .remove(MLS.LeafIndex(value: 1)),
			sign: other.alice.sign,
			framing: .clear
		).output.verified
		#expect(throws: MLS.GroupError.wrongGroup) {
			try Fixture.commit(
				a, alice, proposals: [.reference(foreign.ref)],
				verifiedProposals: [foreign])
		}
	}

	@Test(
		"a rotating Update proposal lands by reference and the rotated key signs next; a duplicate key is refused"
	)
	func rotatingUpdateByReference() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(identity: "carol")
		let adding = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier)
		let bobAt2 = try Fixture.receive(b, bob, adding).applied
		let rotated = try Fixture.Signer(bob.signer.suite, identity: "bob-2")
		let provider = bob.provider
		let sign: MLS.SigningClosure = { request in
			try provider.sign(
				privateKey: request.role == .framedContent
					? bob.signer.secretKey : rotated.secretKey,
				content: request.signContent)
		}
		let identity = MLS.NewSigningIdentity(
			credential: rotated.credential, signatureKey: rotated.publicKey)
		let transition = try bobAt2.proposingUpdate(
			provider, encryptionKey: try provider.hpkeGenerateKeyPair(), sign: sign,
			framing: .clear, newIdentity: identity)
		let sent = transition.output
		let seen = try adding.after.verifying(
			alice.provider, proposal: try sent.message.asPublic,
			carrier: sent.carrier)
		let commit = try Fixture.commit(
			adding.after, alice, proposals: [.reference(seen.ref)],
			verifiedProposals: [seen])
		let bobAt3 = try Fixture.receive(
			transition.group, bob, commit.message, carrier: commit.carrier,
			verifiedProposals: [sent.verified]
		).applied
		#expect(bobAt3.roster[1].presentation.credential == rotated.credential)
		let reply = try Fixture.commit(bobAt3, bob, sign: rotated.signingClosure)
		#expect(
			try Fixture.receive(commit.after, alice, reply).applied.context
				== reply.after.context)

		#expect(throws: MLS.GroupError.duplicateSignatureKey(leaf: MLS.LeafIndex(value: 0)))
		{
			try bobAt2.proposingUpdate(
				provider, encryptionKey: try provider.hpkeGenerateKeyPair(),
				sign: sign,
				newIdentity: MLS.NewSigningIdentity(
					credential: bob.signer.credential,
					signatureKey: alice.signer.publicKey))
		}
	}

	@Test("two Update proposals in one epoch keep both secrets, so either can land")
	func firstOfTwoUpdatesLands() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let provider = bob.provider
		let first = try b.proposingUpdate(
			provider, encryptionKey: try provider.hpkeGenerateKeyPair(), sign: bob.sign,
			framing: .clear)
		let second = try first.group.proposingUpdate(
			provider, encryptionKey: try provider.hpkeGenerateKeyPair(), sign: bob.sign,
			framing: .clear)
		let seen = try a.verifying(
			alice.provider, proposal: try first.output.message.asPublic,
			carrier: first.output.carrier)
		let commit = try Fixture.commit(
			a, alice, proposals: [.reference(seen.ref)], verifiedProposals: [seen])
		let bobAt2 = try Fixture.receive(
			second.group, bob, commit.message, carrier: commit.carrier,
			verifiedProposals: [first.output.verified]
		).applied
		let reply = try Fixture.commit(bobAt2, bob)
		#expect(
			try Fixture.receive(commit.after, alice, reply).applied.context
				== reply.after.context)
	}

	@Test(
		"proposing an Add whose leaf does not list slim_mls throws, and an invalid private proposal is rejected with its generation spent"
	)
	func proposalRulesAndInvalidPrivateProposal() throws {
		let suite = MLS.CipherSuite(id: 0x0001)
		let (alice, bob, a, b) = try Fixture.pair()
		let plain = try Fixture.member(
			suite, identity: "dave", capabilities: Fixture.capabilities(suite))
		#expect(throws: Slim.WireRuleError.slimMLSExtensionRequired) {
			try a.proposing(
				alice.provider, .add(plain.keyPackage), carrier: plain.carrier,
				sign: alice.sign)
		}

		let original = bob.keyPackage.leafNode
		let leaf = try Slim.LeafNode(
			tbs: Slim.LeafNodeTBS(
				encryptionKeyRef: original.encryptionKeyRef,
				signatureKeyRef: Slim.SignaturePublicKeyRef(
					Data(repeating: 5, count: 3)),
				credentialRef: original.credentialRef,
				capabilities: original.capabilities,
				source: .update, extensions: original.extensions,
				placement: .inGroup(
					groupID: a.context.groupID, leafIndex: b.myLeafIndex)),
			signatureRef: original.signatureRef, proof: nil)
		var sender = a
		let framed = Slim.FramedContent(
			groupID: a.context.groupID, epoch: 1, sender: .member(a.myLeafIndex),
			authenticatedData: Data(), content: .proposal(.update(leaf)))
		let signature = try MLS.sign(
			alice.sign, role: .framedContent, label: "FramedContentTBS",
			content: try framed.signedContent(
				wireFormat: Slim.Envelope.encrypted.wireFormat,
				groupContext: a.context
			).toBeSigned())
		let body = try Slim.PrivateMessageContent(
			content: framed.content,
			auth: Slim.FramedContentAuthData(
				signature: .signature(Slim.Signature(signature)),
				confirmationTag: nil)
		).encode(paddingLength: 0)
		let message = try Fixture.seal(&sender, alice, body, .proposal)
		let hashSize = alice.provider.hashSize
		var receiver = b
		let verification = try receiver.verify(
			bob.provider, decryptingProposal: message, carrier: .init())
		guard case .rejected(let rejection) = verification else {
			throw Fixture.Failure("an invalid private proposal was not rejected")
		}
		#expect(
			rejection.reason as? Slim.InvalidReference
				== .lengthMismatch(expected: hashSize, actual: 3))
		#expect(rejection.sender == a.myLeafIndex)
		#expect(rejection.epoch == 1)
		#expect(throws: MLS.GroupError.generationAlreadyConsumed(generation: 0)) {
			try receiver.verify(
				bob.provider, decryptingProposal: message, carrier: .init())
		}
	}

	@Test(
		"proposing a custom proposal the classifier maps to an update throws migratedUpdateHasNoPendingSecret"
	)
	func customUpdateNotProposable() throws {
		let members = try customMembers("alice", "bob")
		let (alice, bob) = (members[0], members[1])
		let classifier = Slim.CustomProposalClassifier { type, body in
			type == Self.customType ? .update(try Slim.LeafNode(mlsEncoded: body)) : nil
		}
		let group = try alice.create(classifier: classifier)
		#expect(throws: MLS.GroupError.migratedUpdateHasNoPendingSecret) {
			try group.proposing(
				alice.provider,
				.custom(
					type: Self.customType,
					body: try bob.keyPackage.leafNode.mlsEncoded()),
				carrier: bob.carrier, sign: alice.sign)
		}
	}
}
