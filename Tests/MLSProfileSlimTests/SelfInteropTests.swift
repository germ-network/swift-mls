import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSProfileSlim
import MLSVocabulary
import SecretBytes
import Testing

/// Two and three Slim members interoperating through the group API.
@Suite struct SelfInteropTests {
	@Test(
		"a member joined through the join seam has the committer's context, tree and confirmation tag"
	)
	func joinedMemberMatchesGroup() throws {
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let carol = try Fixture.member(identity: "carol")
		let two = try Fixture.commit(
			try alice.create(), alice, proposals: [Fixture.add(bob)],
			carrier: bob.carrier,
			path: false)
		let joinedBob = try Fixture.join(bob, two, at: 1)
		#expect(joinedBob.context == two.after.context)
		#expect(joinedBob.roster == two.after.roster)
		#expect(joinedBob.myLeafIndex == MLS.LeafIndex(value: 1))
		#expect(joinedBob.epoch == 1)

		let three = try Fixture.commit(
			two.after, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier)
		let joinedCarol = try Fixture.join(carol, three, at: 2)
		#expect(joinedCarol.context == three.after.context)
		#expect(joinedCarol.roster == three.after.roster)

		var wrongTreeHash = three.welcome.context
		wrongTreeHash.treeHash[0] ^= 1
		#expect(throws: MLS.TreeKEM.TreeError.treeHashMismatch) {
			try Fixture.join(carol, three, at: 2, context: wrongTreeHash)
		}
		let wrongTag = Fixture.Sent(
			message: three.message, carrier: three.carrier, before: three.before,
			after: three.after, effects: three.effects,
			welcome: Fixture.Welcome(
				context: three.welcome.context, tree: three.welcome.tree,
				inputs: three.welcome.inputs,
				confirmationTag: MLS.ConfirmationTag(Data(repeating: 1, count: 32)))
		)
		#expect(throws: MLS.GroupError.confirmationTagMismatch) {
			try Fixture.join(carol, wrongTag, at: 2)
		}
	}

	@Test(
		"a join succeeds with HPKE keys missing and reports the missing copath keys")
	func joinWithUnresolvedKeys() throws {
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let sent = try Fixture.commit(
			try alice.create(), alice, proposals: [Fixture.add(bob)],
			carrier: bob.carrier,
			path: false)
		let full = try Fixture.join(bob, sent, at: 1)
		#expect(full.unresolvedEncryptionKeys.isEmpty)

		var withoutKeys = sent.after.treeObjects()
		withoutKeys.hpkePublicKeys = []
		let joined = try Fixture.join(bob, sent, at: 1, carrier: withoutKeys)
		#expect(
			joined.unresolvedEncryptionKeys == [
				MLS.Slim.ReferenceID(alice.keyPackage.leafNode.encryptionKeyRef)
			])

		var withoutCredentials = sent.after.treeObjects()
		withoutCredentials.credentials = []
		let missing = #expect(throws: MLS.Slim.UnresolvedReferences.self) {
			try Fixture.join(bob, sent, at: 1, carrier: withoutCredentials)
		}
		#expect(missing?.missing.count == 2)

		let carol = try Fixture.member(identity: "carol")
		let three = try Fixture.commit(
			sent.after, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier)
		#expect(
			try Fixture.join(carol, three, at: 2).unresolvedEncryptionKeys.isEmpty)
		var threeWithoutKeys = three.after.treeObjects()
		threeWithoutKeys.hpkePublicKeys = []
		let joinedCarol = try Fixture.join(carol, three, at: 2, carrier: threeWithoutKeys)
		#expect(joinedCarol.unresolvedEncryptionKeys.count == 1)
		#expect(
			!joinedCarol.unresolvedEncryptionKeys.contains(
				MLS.Slim.ReferenceID(alice.keyPackage.leafNode.encryptionKeyRef)))
	}

	@Test(
		"two members: create, add by KeyPackage, then path commits each way")
	func twoMemberAddAndPathCommit() throws {
		for framing in [MLS.Slim.Envelope.clear, .encrypted] {
			let (alice, bob, a, b) = try Fixture.pair(framing: framing)
			#expect(a.context == b.context)
			let fromAlice = try Fixture.commit(a, alice, framing: framing)
			let bobAfter = try Fixture.receive(b, bob, fromAlice).applied
			#expect(bobAfter.context == fromAlice.after.context)
			let fromBob = try Fixture.commit(bobAfter, bob, framing: framing)
			let aliceAfter = try Fixture.receive(fromAlice.after, alice, fromBob)
				.applied
			#expect(aliceAfter.context == fromBob.after.context)
			#expect(aliceAfter.epoch == 3)
		}
	}

	@Test(
		"the committer of an Add can send a path commit next without a fetch")
	func pathCommitAfterAdd() throws {
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let added = try Fixture.commit(
			try alice.create(), alice, proposals: [Fixture.add(bob)],
			carrier: bob.carrier,
			path: false)
		#expect(added.after.unresolvedEncryptionKeys.isEmpty)
		let next = try Fixture.commit(added.after, alice)
		let bobAfter = try Fixture.receive(try Fixture.join(bob, added, at: 1), bob, next)
		#expect(try bobAfter.applied.context == next.after.context)
	}

	@Test(
		"three members: add, remove and path commits, each processed by all")
	func threeMemberLifecycle() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(identity: "carol")
		let adding = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier)
		let bobAt2 = try Fixture.receive(b, bob, adding).applied
		let carolAt2 = try Fixture.join(carol, adding, at: 2)
		#expect(bobAt2.context == carolAt2.context)
		#expect(bobAt2.unresolvedEncryptionKeys.isEmpty)
		let refresh = try Fixture.commit(adding.after, alice)
		let carolRefreshed = try Fixture.receive(carolAt2, carol, refresh).applied
		#expect(carolRefreshed.unresolvedEncryptionKeys.isEmpty)
		#expect(carolAt2.roster.count == 3)

		let removing = try Fixture.commit(
			adding.after, alice,
			proposals: [.proposal(.remove(MLS.LeafIndex(value: 1)))],
			framing: .encrypted)
		let carolAt3 = try Fixture.receive(carolAt2, carol, removing).applied
		let evicted = try Fixture.receive(bobAt2, bob, removing)
		#expect(carolAt3.context == removing.after.context)
		#expect(carolAt3.roster.map(\.leaf.value) == [0, 2])
		#expect(removing.after.roster.map(\.leaf.value) == [0, 2])
		guard case .applied(let effects) = evicted.result else {
			throw Fixture.Failure("removal not applied")
		}
		#expect(
			effects.events.contains(
				.membershipRemoved(
					leaf: MLS.LeafIndex(value: 1),
					committer: MLS.LeafIndex(value: 0))))

		let fromCarol = try Fixture.commit(carolAt3, carol)
		let aliceAt4 = try Fixture.receive(removing.after, alice, fromCarol).applied
		#expect(aliceAt4.context == fromCarol.after.context)
	}

	@Test(
		"an external PSK proposal commits and processes at every member")
	func externalPskCommits() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let nonce = Data(repeating: 7, count: alice.provider.hashSize)
		let identifier = MLS.PreSharedKeyIdentifier.external(
			pskID: Data("psk".utf8), nonce: nonce)
		let secret = try SecretBytes(
			bytes: Data(repeating: 9, count: alice.provider.hashSize))
		let sent = try Fixture.commit(
			a, alice, proposals: [.proposal(.preSharedKey(identifier))], path: false,
			psk: { _ in secret })
		let received = try Fixture.receive(
			b, bob, sent.message, carrier: sent.carrier, psk: { _ in secret })
		#expect(try received.applied.context == sent.after.context)

		#expect(throws: MLS.GroupError.unresolvedPreSharedKey) {
			try Fixture.receive(b, bob, sent)
		}
	}

	@Test(
		"a psk closure that throws UnresolvedReferences holds a private commit as a PSK failure"
	)
	func pskFailureIsNotAMissingReference() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let identifier = MLS.PreSharedKeyIdentifier.external(
			pskID: Data("psk".utf8),
			nonce: Data(repeating: 7, count: alice.provider.hashSize))
		let secret = try SecretBytes(
			bytes: Data(repeating: 9, count: alice.provider.hashSize))
		let sent = try Fixture.commit(
			a, alice, proposals: [.proposal(.preSharedKey(identifier))], path: false,
			framing: .encrypted, psk: { _ in secret })
		let failure = MLS.Slim.UnresolvedReferences(
			missing: [
				MLS.Slim.ReferenceID(
					MLS.Slim.HPKECiphertextRef(
						Data(
							repeating: 0x99,
							count: alice.provider.hashSize)))
			])
		let received = try Fixture.receive(
			b, bob, sent.message, carrier: sent.carrier, psk: { _ in throw failure })
		let held = try #require(received.unresolved)
		#expect(held.missing.isEmpty)
		#expect(held.preSharedKeyFailures.map(\.id) == [identifier])
		#expect(
			held.preSharedKeyFailures.first?.error as? MLS.Slim.UnresolvedReferences
				== failure)
	}

	@Test(
		"an application (psk_type 3) PSK proposal commits and processes at every member")
	func applicationPskCommits() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let identifier = MLS.PreSharedKeyIdentifier.application(
			componentID: MLS.Extensions.ComponentID(1), pskID: Data("psk".utf8),
			nonce: Data(repeating: 7, count: alice.provider.hashSize))
		let secret = try SecretBytes(
			bytes: Data(repeating: 9, count: alice.provider.hashSize))
		let sent = try Fixture.commit(
			a, alice, proposals: [.proposal(.preSharedKey(identifier))],
			framing: .encrypted, psk: { _ in secret })
		let received = try Fixture.receive(
			b, bob, sent.message, carrier: sent.carrier, psk: { _ in secret })
		#expect(try received.applied.context == sent.after.context)
	}

	@Test("a pathless commit processes at every member")
	func pathlessCommitProcesses() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(identity: "carol")
		let sent = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier,
			path: false)
		let received = try Fixture.receive(b, bob, sent).applied
		#expect(received.context == sent.after.context)
		#expect(received.roster.count == 3)
	}

	@Test(
		"a signature-key-rotating commit processes and the member's next commit verifies under the new key"
	)
	func signatureKeyRotation() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let rotated = try Fixture.Signer(alice.signer.suite, identity: "alice-2")
		let provider = alice.provider
		let sign: MLS.SigningClosure = { request in
			try provider.sign(
				privateKey: request.role == .framedContent
					? alice.signer.secretKey : rotated.secretKey,
				content: request.signContent)
		}
		let rotating = try Fixture.commit(
			a, alice,
			newIdentity: MLS.NewSigningIdentity(
				credential: rotated.credential, signatureKey: rotated.publicKey),
			sign: sign)
		let bobAt2 = try Fixture.receive(b, bob, rotating).applied
		#expect(bobAt2.roster.first?.presentation.credential == rotated.credential)

		let next = try Fixture.commit(rotating.after, alice, sign: rotated.signingClosure)
		#expect(
			try Fixture.receive(bobAt2, bob, next).applied.context == next.after.context
		)
	}

	@Test(
		"the two-member lifecycle runs on every test suite")
	func allSuites() throws {
		for suite in Fixture.suites {
			let (alice, bob, a, b) = try Fixture.pair(suite)
			let fromAlice = try Fixture.commit(a, alice)
			let bobAt2 = try Fixture.receive(b, bob, fromAlice).applied
			let fromBob = try Fixture.commit(bobAt2, bob, framing: .encrypted)
			let aliceAt3 = try Fixture.receive(fromAlice.after, alice, fromBob).applied
			#expect(aliceAt3.context == fromBob.after.context)
		}
	}

	@Test(
		"a joiner resolves every credential, signature key and signature in the tree from the committer's tree objects alone"
	)
	func joinerGetsEveryTreeObjectFromCommitter() throws {
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let carol = try Fixture.member(identity: "carol")
		let two = try Fixture.commit(
			try alice.create(), alice, proposals: [Fixture.add(bob)],
			carrier: bob.carrier,
			path: false)
		let three = try Fixture.commit(
			two.after, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier)

		let joined = try Fixture.join(
			carol, three, at: 2, carrier: three.after.treeObjects())
		#expect(joined.roster == three.after.roster)

		var withoutSignatures = three.after.treeObjects()
		withoutSignatures.signatures = []
		#expect(throws: MLS.Slim.UnresolvedReferences.self) {
			try Fixture.join(carol, three, at: 2, carrier: withoutSignatures)
		}
	}

	@Test(
		"a join into a context without slim_mls, or with a joiner leaf that does not list it, throws slimMLSExtensionRequired before any tree or tag check"
	)
	func joinWithoutSlimExtensionRejected() throws {
		let suite = MLS.CipherSuite(id: 0x0001)
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let mallory = try Fixture.member(
			suite, identity: "mallory", capabilities: Fixture.capabilities(suite))
		let sent = try Fixture.commit(
			try alice.create(), alice, proposals: [Fixture.add(bob)],
			carrier: bob.carrier,
			path: false)

		var withoutExtension = sent.welcome.context
		withoutExtension.extensions = []
		#expect(throws: MLS.Slim.WireRuleError.slimMLSExtensionRequired) {
			try Fixture.join(bob, sent, at: 1, context: withoutExtension)
		}

		var tree = sent.welcome.tree
		tree[2] = .leaf(mallory.keyPackage.leafNode)
		#expect(throws: MLS.Slim.WireRuleError.slimMLSExtensionRequired) {
			try Fixture.join(bob, sent, at: 1, tree: tree)
		}

		var wrongTreeHash = withoutExtension
		wrongTreeHash.treeHash[0] ^= 1
		#expect(throws: MLS.Slim.WireRuleError.slimMLSExtensionRequired) {
			try Fixture.join(bob, sent, at: 1, context: wrongTreeHash)
		}
	}

	@Test(
		"a tree with a trailing blank, an empty tree, or a blank signer or own leaf is rejected"
	)
	func malformedJoinTreesRejected() throws {
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let sent = try Fixture.commit(
			try alice.create(), alice, proposals: [Fixture.add(bob)],
			carrier: bob.carrier,
			path: false)

		#expect(throws: MLS.TreeKEM.TreeError.emptyTree) {
			try Fixture.join(bob, sent, at: 1, tree: [])
		}
		#expect(throws: MLS.TreeKEM.TreeError.trailingBlankLeaves) {
			try Fixture.join(bob, sent, at: 1, tree: sent.welcome.tree + [nil, nil])
		}
		#expect(throws: MLS.GroupError.blankSignerLeaf) {
			try Fixture.join(bob, sent, at: 1, signer: 3)
		}
		#expect(throws: MLS.GroupError.ownLeafNotFound) {
			try Fixture.join(bob, sent, at: 2)
		}
	}
}
