import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSProfileSlim
import MLSVocabulary
import SecretBytes
import Testing

/// Sending a commit: framing, signatures and the outgoing carrier.
@Suite struct CommitSendTests {
	typealias Slim = MLS.Slim

	private func publicMessage(_ message: Slim.Message) throws -> Slim.PublicMessage {
		guard case .publicMessage(let message) = message else {
			throw Failure("not a public message")
		}
		return message
	}

	private func commit(of message: Slim.PublicMessage) throws -> Slim.Commit {
		guard case .commit(let commit) = message.content.content else {
			throw Failure("not a commit")
		}
		return commit
	}

	private struct Failure: Error {
		let reason: String
		init(_ reason: String) { self.reason = reason }
	}

	private func framingSignatureVerifies(
		_ message: Slim.PublicMessage, signature: Slim.Signature,
		key: MLS.SignaturePublicKey,
		context: MLS.GroupContext, provider: any MLS.CipherSuiteProvider
	) throws -> Bool {
		try MLS.verifyWithLabel(
			provider, publicKey: key, label: "FramedContentTBS",
			content: try message.content.signedContent(
				wireFormat: Slim.Draft01.WireFormat.publicMessage,
				groupContext: context
			).toBeSigned(), signature: signature.data)
	}

	@Test(
		"a public commit's framing signature is a signature_ref whose bytes are in the carrier"
	)
	func publicCommitUsesSignatureRefInCarrier() throws {
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let group = try alice.create()
		let sent = try Fixture.commit(
			group, alice, proposals: [Fixture.add(bob)], carrier: bob.carrier,
			path: false)

		let message = try publicMessage(sent.message)
		guard case .signatureRef(let ref) = message.auth.signature else {
			throw Failure("framing signature is inline")
		}
		let signature = try #require(
			try sent.carrier.signatures.first {
				try Slim.SignatureRef.compute(for: $0, using: alice.provider) == ref
			})
		#expect(
			try framingSignatureVerifies(
				message, signature: signature, key: alice.signer.publicKey,
				context: group.context, provider: alice.provider))
		#expect(message.membershipTag != nil)
		#expect(sent.carrier.signatures.count == bob.carrier.signatures.count + 1)
		#expect(try Slim.Message(mlsEncoded: sent.message.mlsEncoded()) == sent.message)
	}

	@Test(
		"a private commit's framing signature is inline and its carrier holds no framing signature"
	)
	func privateCommitSignsInline() throws {
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let group = try alice.create()
		let sent = try Fixture.commit(
			group, alice, proposals: [Fixture.add(bob)], carrier: bob.carrier,
			path: false,
			framing: .encrypted)

		guard case .privateMessage = sent.message else { throw Failure("not private") }
		#expect(sent.carrier.signatures == bob.carrier.signatures)
		#expect(try Slim.Message(mlsEncoded: sent.message.mlsEncoded()) == sent.message)
	}

	@Test("a path commit with an unchanged signature key still carries a framing signature")
	func commitAlwaysCarriesFramingSignature() throws {
		let alice = try Fixture.member()
		let group = try alice.create()
		let sent = try Fixture.commit(group, alice)

		let message = try publicMessage(sent.message)
		#expect(try commit(of: message).path != nil)
		guard case .signatureRef(let ref) = message.auth.signature else {
			throw Failure("framing signature is inline")
		}
		#expect(
			try sent.carrier.signatures.contains {
				try Slim.SignatureRef.compute(for: $0, using: alice.provider) == ref
			})
		let decoded = try Slim.PublicMessage(mlsEncoded: message.mlsEncoded())
		#expect(decoded == message)
	}

	@Test("every reference in a sent commit resolves from its carrier")
	func carrierResolvesEveryReference() throws {
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let carol = try Fixture.member(identity: "carol")
		let provider = alice.provider
		let two = try Fixture.commit(
			try alice.create(), alice, proposals: [Fixture.add(bob)],
			carrier: bob.carrier,
			path: false)
		let sent = try Fixture.commit(
			two.after, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier)

		let resolver = try Fixture.resolver(sent.carrier, using: provider)
		func resolves<Object>(_ ref: Slim.Ref<Object>) -> Bool {
			if case .resolved = resolver.resolve(ref, using: provider) { return true }
			return false
		}
		func leafResolves(_ leaf: Slim.LeafNode) -> Bool {
			resolves(leaf.encryptionKeyRef) && resolves(leaf.signatureKeyRef)
				&& resolves(leaf.credentialRef) && resolves(leaf.signatureRef)
		}
		let message = try publicMessage(sent.message)
		let commit = try commit(of: message)
		guard case .proposal(.add(let added)) = commit.proposals[0] else {
			throw Failure("no add")
		}
		#expect(leafResolves(added.leafNode))
		#expect(resolves(added.outerKeyPackage.initKeyRef))
		let path = try #require(commit.path)
		#expect(leafResolves(path.leafNode))
		#expect(!path.nodes.isEmpty)
		#expect(path.nodes.allSatisfy { resolves($0.encryptionKeyRef) })
		#expect(path.nodes.flatMap(\.encryptedPathSecretRefs).count == 1)
		#expect(path.nodes.flatMap(\.encryptedPathSecretRefs).allSatisfy { resolves($0) })
		guard case .signatureRef(let signatureRef) = message.auth.signature else {
			throw Failure("framing signature is inline")
		}
		#expect(resolves(signatureRef))
	}

	@Test("a commit without randomness has no path when the proposals allow it")
	func pathlessCommitWhenAllowed() throws {
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let sent = try Fixture.commit(
			try alice.create(), alice, proposals: [Fixture.add(bob)],
			carrier: bob.carrier,
			path: false)
		#expect(try commit(of: publicMessage(sent.message)).path == nil)
	}

	@Test(
		"a commit without randomness throws pathRequired for an empty or path-requiring proposal list"
	)
	func pathRequiredWithoutRandomness() throws {
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let two = try Fixture.commit(
			try alice.create(), alice, proposals: [Fixture.add(bob)],
			carrier: bob.carrier,
			path: false)
		#expect(throws: MLS.GroupError.pathRequired) {
			try Fixture.commit(two.after, alice, path: false)
		}
		#expect(throws: MLS.GroupError.pathRequired) {
			try Fixture.commit(
				two.after, alice,
				proposals: [.proposal(.remove(MLS.LeafIndex(value: 1)))],
				path: false)
		}
	}

	@Test(
		"a rotation needs a path, and one to another member's signature key is refused unsigned"
	)
	func rotationIsRefusedWithoutPathOrToDuplicateKey() throws {
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let two = try Fixture.commit(
			try alice.create(), alice, proposals: [Fixture.add(bob)],
			carrier: bob.carrier,
			path: false)
		let fresh = try Fixture.Signer(alice.signer.suite, identity: "alice-2")
		let carol = try Fixture.member(identity: "carol")
		#expect(throws: MLS.GroupError.pathRequired) {
			try Fixture.commit(
				two.after, alice, proposals: [Fixture.add(carol)],
				carrier: carol.carrier,
				path: false,
				newIdentity: MLS.NewSigningIdentity(
					credential: fresh.credential, signatureKey: fresh.publicKey)
			)
		}

		let leafRequests = Locked(0)
		let sign: MLS.SigningClosure = { request in
			if request.role == .leafNode { leafRequests.withLock { $0 += 1 } }
			return try alice.sign(request)
		}
		#expect(throws: MLS.GroupError.duplicateSignatureKey(leaf: MLS.LeafIndex(value: 1)))
		{
			try Fixture.commit(
				two.after, alice,
				newIdentity: MLS.NewSigningIdentity(
					credential: alice.signer.credential,
					signatureKey: bob.signer.publicKey),
				sign: sign)
		}
		#expect(leafRequests.withLock { $0 } == 0)
	}

	@Test("a rotating commit signs the path leaf with the new key and the framing with the old")
	func signatureKeyRotationSignsLeafWithNewKey() throws {
		let alice = try Fixture.member()
		let rotated = try Fixture.Signer(alice.signer.suite, identity: "alice-2")
		let provider = alice.provider
		let sign: MLS.SigningClosure = { request in
			switch request.role {
			case .framedContent:
				try provider.sign(
					privateKey: alice.signer.secretKey,
					content: request.signContent)
			default:
				try provider.sign(
					privateKey: rotated.secretKey, content: request.signContent)
			}
		}
		let group = try alice.create()
		let sent = try Fixture.commit(
			group, alice,
			newIdentity: MLS.NewSigningIdentity(
				credential: rotated.credential, signatureKey: rotated.publicKey),
			sign: sign)

		let message = try publicMessage(sent.message)
		let leaf = try #require(try commit(of: message).path).leafNode
		#expect(leaf.signatureKeyRef == (try rotated.signatureKeyRef))
		#expect(leaf.credentialRef == (try rotated.credentialRef))
		let resolver = try Fixture.resolver(sent.carrier, using: provider)
		guard
			case .resolved(let leafSignature) = resolver.resolve(
				leaf.signatureRef, using: provider)
		else { throw Failure("leaf signature missing") }
		let tbs = try leaf.toBeSigned(
			placement: .inGroup(
				groupID: group.context.groupID, leafIndex: group.myLeafIndex))
		#expect(
			try MLS.verifyWithLabel(
				provider, publicKey: rotated.publicKey, label: "LeafNodeTBS",
				content: tbs.mlsEncoded(), signature: leafSignature.data))
		guard case .signatureRef(let ref) = message.auth.signature,
			case .resolved(let framing) = resolver.resolve(ref, using: provider)
		else { throw Failure("framing signature missing") }
		#expect(
			try framingSignatureVerifies(
				message, signature: framing, key: alice.signer.publicKey,
				context: group.context, provider: provider))
		#expect(
			!(try framingSignatureVerifies(
				message, signature: framing, key: rotated.publicKey,
				context: group.context, provider: provider)))
		#expect(sent.after.roster.first?.presentation.signatureKey == rotated.publicKey)
	}

	@Test("committing returns the old epoch; applying its pending advances it")
	func committingDoesNotAdvanceEpoch() throws {
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let group = try alice.create()
		let transition = try group.committing(
			alice.provider, proposals: [Fixture.add(bob)], carrier: bob.carrier,
			sign: alice.sign, randomness: nil, lifetimeCheck: .unchecked)
		let before = transition.group
		let pending = transition.takeOutput().takePending()

		#expect(before.epoch == 0)
		#expect(pending.base == group.context)
		#expect(pending.newContext.epoch == 1)
		let applied = try pending.apply(onto: before)
		#expect(applied.group.epoch == 1)
		#expect(applied.group.roster.count == 2)
		#expect(group.epoch == 0)
	}

	@Test("applying this member's own commit does not run the group's post-commit check")
	func ownCommitSkipsPostCommitCheck() throws {
		struct Rejected: Error {}
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let calls = Locked(0)
		let group = try Slim.Group.create(
			alice.provider, groupID: Data("g".utf8), keyPackage: alice.keyPackage,
			carrier: alice.carrier, leafSecretKey: alice.leafSecretKey, extensions: [],
			epochSecret: SecretBytes(randomByteCount: alice.provider.hashSize),
			lifetimeCheck: .unchecked, leafAuthentication: .standard,
			classifier: .opaque,
			postCommitCheck: { _, _ in
				calls.withLock { $0 += 1 }
				throw Rejected()
			})
		let sent = try Fixture.commit(
			group, alice, proposals: [Fixture.add(bob)], carrier: bob.carrier)
		#expect(sent.after.epoch == 1)
		#expect(calls.withLock { $0 } == 0)
	}
}
