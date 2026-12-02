import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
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
		var threeWithoutKeys = three.after.treeObjects()
		threeWithoutKeys.hpkePublicKeys = []
		let joinedCarol = try Fixture.join(carol, three, at: 2, carrier: threeWithoutKeys)
		#expect(joinedCarol.unresolvedEncryptionKeys.count == 1)
		#expect(
			!joinedCarol.unresolvedEncryptionKeys.contains(
				MLS.Slim.ReferenceID(alice.keyPackage.leafNode.encryptionKeyRef)))
	}

	@Test(
		"two members: create, add by KeyPackage, then path commits each way",
		.disabled("Pending implementation"))
	func twoMemberAddAndPathCommit() throws {}

	@Test(
		"the committer of an Add can send a path commit next without a fetch",
		.disabled("Pending implementation"))
	func pathCommitAfterAdd() throws {}

	@Test(
		"three members: add, remove and path commits, each processed by all",
		.disabled("Pending implementation"))
	func threeMemberLifecycle() throws {}

	@Test(
		"an external PSK proposal commits and processes at every member",
		.disabled("Pending implementation"))
	func externalPskCommits() throws {}

	@Test(
		"an application (psk_type 3) PSK proposal commits and processes at every member",
		.disabled("Pending implementation"))
	func applicationPskCommits() throws {}

	@Test("a pathless commit processes at every member", .disabled("Pending implementation"))
	func pathlessCommitProcesses() throws {}

	@Test(
		"a signature-key-rotating commit processes and the member's next commit verifies under the new key",
		.disabled("Pending implementation"))
	func signatureKeyRotation() throws {}

	@Test(
		"the two-member lifecycle runs on every test suite",
		.disabled("Pending implementation"))
	func allSuites() throws {}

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
