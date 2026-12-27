import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import SecretBytes
import Testing

/// A commit that adds members emits a SlimWelcome (-01 §8–§8.3).
@Suite struct WelcomeSendTests {
	typealias Slim = MLS.Slim

	/// alice's commit adding `members` to a one-member group.
	private func adding(
		_ members: [Fixture.Member], by alice: Fixture.Member,
		presentation: Slim.WelcomePresentation = .encrypted,
		path: Bool = true
	) throws -> Fixture.Sent {
		try Fixture.commit(
			try alice.create(), alice, proposals: members.map(Fixture.add),
			carrier: Slim.LargeObjectCarrier(
				hpkePublicKeys: members.flatMap(\.carrier.hpkePublicKeys),
				signaturePublicKeys: members.flatMap(\.carrier.signaturePublicKeys),
				credentials: members.flatMap(\.carrier.credentials),
				signatures: members.flatMap(\.carrier.signatures)),
			path: path, presentation: presentation)
	}

	private func welcome(_ sent: Fixture.Sent) throws -> Slim.SentWelcome {
		try #require(sent.sentWelcome)
	}

	private func ref(_ member: Fixture.Member) throws -> Slim.Recipient {
		.keyPackageRef(try .compute(for: member.keyPackage, using: member.provider))
	}

	private func info(
		_ sent: Fixture.Sent, _ member: Fixture.Member
	) throws -> Slim.GroupInfo {
		try Fixture.groupInfo(
			of: try Fixture.delivered(sent),
			welcomeSecret: sent.welcome.inputs.welcomeSecret,
			provider: member.provider)
	}

	private func groupInfoVerifies(
		_ info: Slim.GroupInfo, signature: Slim.Signature, key: MLS.SignaturePublicKey,
		provider: any MLS.CipherSuiteProvider
	) throws -> Bool {
		try MLS.verifyWithLabel(
			provider, publicKey: key, label: "GroupInfoTBS", content: info.toBeSigned(),
			signature: signature.data)
	}

	@Test(
		"an encrypted Welcome names each new member by KeyPackageRef and seals a GroupInfo with an inline signature",
		arguments: Fixture.suites)
	func encryptedWelcomeShape(suite: MLS.CipherSuite) throws {
		let alice = try Fixture.member(suite)
		let bob = try Fixture.member(suite, identity: "bob")
		let sent = try adding([bob], by: alice)
		let message = try welcome(sent).message

		#expect(message.cipherSuite == suite)
		#expect(message.secrets.map(\.recipient) == [try ref(bob)])
		guard case .encrypted = message.groupInfo else {
			throw Fixture.Failure("group_info is not encrypted")
		}
		let info = try info(sent, alice)
		guard case .signature = info.signature else {
			throw Fixture.Failure("the sealed GroupInfo has a signature_ref")
		}
		#expect(info.groupContext == sent.welcome.context)
		#expect(info.confirmationTag == sent.welcome.confirmationTag)
		#expect(info.signer == MLS.LeafIndex(value: 0))
		let tree = try #require(
			info.extensions.first {
				$0.type == Slim.Draft01.ExtensionType.slimRatchetTree
			})
		#expect(try Slim.decodeRatchetTree(tree.data) == sent.welcome.tree)
		#expect(try welcome(sent).carrier == Slim.LargeObjectCarrier())
		#expect(try welcome(sent).groupInfo == nil)
		#expect(try Slim.Welcome(mlsEncoded: message.mlsEncoded()) == message)
	}

	@Test(
		"a plaintext Welcome carries a signature_ref GroupInfo whose signature is in the carrier"
	)
	func plaintextWelcomeShape() throws {
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let sent = try adding([bob], by: alice, presentation: .plaintext(.keyPackageRef))
		let sentWelcome = try welcome(sent)

		guard case .plaintext(let info) = sentWelcome.message.groupInfo else {
			throw Fixture.Failure("group_info is not plaintext")
		}
		guard case .signatureRef(let signatureRef) = info.signature else {
			throw Fixture.Failure("the clear GroupInfo has an inline signature")
		}
		let signature = try #require(
			try sentWelcome.carrier.signatures.first {
				try Slim.SignatureRef.compute(for: $0, using: alice.provider)
					== signatureRef
			})
		#expect(sentWelcome.carrier.signatures.count == 1)
		#expect(
			try groupInfoVerifies(
				info, signature: signature, key: alice.signer.publicKey,
				provider: alice.provider))
		#expect(sentWelcome.message.secrets.map(\.recipient) == [try ref(bob)])
		let context = try Fixture.encoded(info, in: .clear)
		let secrets = try Fixture.groupSecrets(
			sentWelcome.message.secrets[0], context: context, key: bob.initSecretKey,
			provider: bob.provider)
		#expect(secrets.joinerSecret == sent.welcome.inputs.joinerSecret)
		#expect(sentWelcome.groupInfo == nil)
	}

	@Test(
		"a leaf_node_index recipient is encrypted to the new leaf's HPKE key under the clear GroupInfo context"
	)
	func leafIndexRecipientShape() throws {
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let sent = try adding([bob], by: alice, presentation: .plaintext(.leafNodeIndex))
		let message = try welcome(sent).message

		#expect(
			message.secrets.map(\.recipient) == [
				.leafNodeIndex(MLS.LeafIndex(value: 1))
			])
		let context = try Fixture.entryContext(of: message, info: nil)
		let secrets = try Fixture.groupSecrets(
			message.secrets[0], context: context, key: bob.leafSecretKey,
			provider: bob.provider)
		#expect(secrets.joinerSecret == sent.welcome.inputs.joinerSecret)
		#expect(throws: (any Error).self) {
			try Fixture.groupSecrets(
				message.secrets[0], context: context, key: bob.initSecretKey,
				provider: bob.provider)
		}
	}

	@Test(
		"an omitted GroupInfo leaves group_info absent and returns the exact GroupInfo for the DS"
	)
	func omittedGroupInfoShape() throws {
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let sent = try adding([bob], by: alice, presentation: .omitted(.leafNodeIndex))
		let sentWelcome = try welcome(sent)

		#expect(sentWelcome.message.groupInfo == nil)
		let info = try #require(sentWelcome.groupInfo)
		guard case .signatureRef = info.signature else {
			throw Fixture.Failure("the omitted GroupInfo has an inline signature")
		}
		#expect(sentWelcome.carrier.signatures.count == 1)
		let secrets = try Fixture.groupSecrets(
			sentWelcome.message.secrets[0], context: Fixture.encoded(info, in: .clear),
			key: bob.leafSecretKey, provider: bob.provider)
		#expect(secrets.joinerSecret == sent.welcome.inputs.joinerSecret)
		#expect(
			try Slim.Welcome(mlsEncoded: sentWelcome.message.mlsEncoded()).groupInfo
				== nil)
	}

	@Test(
		"the Welcome has one entry per Add, in proposal order, including Adds that fill blank leaves"
	)
	func oneEntryPerAddInOrder() throws {
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let carol = try Fixture.member(identity: "carol")
		let dave = try Fixture.member(identity: "dave")
		let erin = try Fixture.member(identity: "erin")
		let two = try Fixture.commit(
			try alice.create(), alice, proposals: [Fixture.add(bob)],
			carrier: bob.carrier,
			path: false)
		let three = try Fixture.commit(
			two.after, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier)
		let carrier = Slim.LargeObjectCarrier(
			hpkePublicKeys: dave.carrier.hpkePublicKeys + erin.carrier.hpkePublicKeys,
			signaturePublicKeys: dave.carrier.signaturePublicKeys
				+ erin.carrier.signaturePublicKeys,
			credentials: dave.carrier.credentials + erin.carrier.credentials,
			signatures: dave.carrier.signatures + erin.carrier.signatures)
		// Dave fills the blank leaf 1; erin extends the tree to leaf 3.
		for presentation in [
			Slim.WelcomePresentation.encrypted, .plaintext(.leafNodeIndex),
		] {
			let sent = try Fixture.commit(
				three.after, alice,
				proposals: [
					.proposal(.remove(MLS.LeafIndex(value: 1))),
					Fixture.add(dave),
					Fixture.add(erin),
				], carrier: carrier, presentation: presentation)

			let message = try welcome(sent).message
			let leaves = [MLS.LeafIndex(value: 1), MLS.LeafIndex(value: 3)]
			let expected: [Slim.Recipient] =
				presentation == .encrypted
				? [try ref(dave), try ref(erin)] : leaves.map { .leafNodeIndex($0) }
			#expect(message.secrets.map(\.recipient) == expected)
			let context = try Fixture.entryContext(of: message, info: nil)
			for ((entry, member), leaf) in zip(
				zip(message.secrets, [dave, erin]), leaves)
			{
				#expect(
					sent.welcome.tree[Int(leaf.value) * 2]
						== .leaf(member.keyPackage.leafNode))
				let secrets = try Fixture.groupSecrets(
					entry, context: context,
					key: presentation == .encrypted
						? member.initSecretKey : member.leafSecretKey,
					provider: member.provider)
				#expect(secrets.pathSecret == sent.welcome.inputs.pathSecrets[leaf])
				#expect(secrets.pathSecret != nil)
			}
		}
	}

	@Test("GroupSecrets carry the joiner secret, each added leaf's path secret and the PSK ids")
	func groupSecretsContents() throws {
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let identifier = MLS.PreSharedKeyIdentifier.external(
			pskID: Data("psk".utf8),
			nonce: Data(repeating: 7, count: alice.provider.hashSize))
		let secret = try SecretBytes(
			bytes: Data(repeating: 9, count: alice.provider.hashSize))
		let sent = try Fixture.commit(
			try alice.create(), alice,
			proposals: [Fixture.add(bob), .proposal(.preSharedKey(identifier))],
			carrier: bob.carrier, psk: { _ in secret })
		let message = try welcome(sent).message

		let secrets = try Fixture.groupSecrets(
			message.secrets[0], context: Fixture.entryContext(of: message, info: nil),
			key: bob.initSecretKey, provider: bob.provider)
		#expect(secrets.joinerSecret == sent.welcome.inputs.joinerSecret)
		#expect(
			secrets.pathSecret
				== sent.welcome.inputs.pathSecrets[MLS.LeafIndex(value: 1)])
		#expect(secrets.pathSecret != nil)
		#expect(secrets.psks == [identifier])
	}

	@Test("the GroupInfo verifies under the committer's new leaf")
	func groupInfoSignatureVerifies() throws {
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let rotated = try Fixture.Signer(alice.signer.suite, identity: "alice-2")
		let provider = alice.provider
		let sign: MLS.SigningClosure = { request in
			try provider.sign(
				privateKey: request.role == .framedContent
					? alice.signer.secretKey : rotated.secretKey,
				content: request.signContent)
		}
		let rotation = MLS.NewSigningIdentity(
			credential: rotated.credential, signatureKey: rotated.publicKey)
		let sent = try Fixture.commit(
			try alice.create(), alice, proposals: [Fixture.add(bob)],
			carrier: bob.carrier,
			newIdentity: rotation, sign: sign)

		let aliceInfo = try info(sent, alice)
		guard case .signature(let signature) = aliceInfo.signature else {
			throw Fixture.Failure("inline signature expected")
		}
		#expect(
			try groupInfoVerifies(
				aliceInfo, signature: signature, key: rotated.publicKey,
				provider: provider))
		#expect(
			try !groupInfoVerifies(
				aliceInfo, signature: signature, key: alice.signer.publicKey,
				provider: provider))

		let (pairAlice, pairBob, _, bobGroup) = try Fixture.pair()
		let carol = try Fixture.member(identity: "carol")
		let fromBob = try Fixture.commit(
			bobGroup, pairBob, proposals: [Fixture.add(carol)], carrier: carol.carrier)
		let bobInfo = try info(fromBob, pairAlice)
		guard case .signature(let bobSignature) = bobInfo.signature else {
			throw Fixture.Failure("inline signature expected")
		}
		#expect(bobInfo.signer == MLS.LeafIndex(value: 1))
		#expect(
			try groupInfoVerifies(
				bobInfo, signature: bobSignature, key: pairBob.signer.publicKey,
				provider: provider))

		let misrouted: MLS.SigningClosure = { request in
			try provider.sign(
				privateKey: request.role == .groupInfo
					? bob.signer.secretKey : alice.signer.secretKey,
				content: request.signContent)
		}
		#expect(throws: MLS.CryptoError.self) {
			try Fixture.commit(
				try alice.create(), alice, proposals: [Fixture.add(bob)],
				carrier: bob.carrier, path: false, sign: misrouted)
		}
	}

	@Test("a missing init key throws UnresolvedReferences naming it before anything is signed")
	func missingInitKeyIsUnresolved() throws {
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let provider = alice.provider
		var carrier = bob.carrier
		carrier.hpkePublicKeys.removeAll {
			(try? Slim.HPKEPublicKeyRef.compute(for: $0, using: provider))
				== bob.keyPackage.outerKeyPackage.initKeyRef
		}
		let signed = Locked(0)
		let sign: MLS.SigningClosure = { request in
			signed.withLock { $0 += 1 }
			return try alice.sign(request)
		}
		let initRef = Slim.ReferenceID(bob.keyPackage.outerKeyPackage.initKeyRef)
		#expect(throws: Slim.UnresolvedReferences(missing: [initRef])) {
			try Fixture.commit(
				try alice.create(), alice, proposals: [Fixture.add(bob)],
				carrier: carrier,
				sign: sign)
		}
		let carol = try Fixture.member(identity: "carol")
		var both = carol.carrier
		both.hpkePublicKeys.removeAll {
			(try? Slim.HPKEPublicKeyRef.compute(for: $0, using: provider))
				== carol.keyPackage.outerKeyPackage.initKeyRef
		}
		both.hpkePublicKeys += carrier.hpkePublicKeys
		both.signaturePublicKeys += carrier.signaturePublicKeys
		both.credentials += carrier.credentials
		both.signatures += carrier.signatures
		let carolInit = Slim.ReferenceID(carol.keyPackage.outerKeyPackage.initKeyRef)
		#expect(throws: Slim.UnresolvedReferences(missing: [initRef, carolInit])) {
			try Fixture.commit(
				try alice.create(), alice,
				proposals: [Fixture.add(bob), Fixture.add(carol)], carrier: both,
				sign: sign)
		}
		let leafRef = Slim.ReferenceID(bob.keyPackage.leafNode.encryptionKeyRef)
		carrier.hpkePublicKeys = bob.carrier.hpkePublicKeys.filter {
			(try? Slim.HPKEPublicKeyRef.compute(for: $0, using: provider))
				== bob.keyPackage.outerKeyPackage.initKeyRef
		}
		#expect(throws: Slim.UnresolvedReferences(missing: [leafRef])) {
			try Fixture.commit(
				try alice.create(), alice, proposals: [Fixture.add(bob)],
				carrier: carrier,
				presentation: .plaintext(.leafNodeIndex), sign: sign)
		}
		#expect(signed.withLock { $0 } == 0)
	}

	@Test("a commit that adds nobody emits no Welcome")
	func noAddsNoWelcome() throws {
		let alice = try Fixture.member()
		let sent = try Fixture.commit(try alice.create(), alice)
		#expect(sent.sentWelcome == nil)
	}
}
