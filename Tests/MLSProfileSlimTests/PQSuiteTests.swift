import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import Testing

/// `MLS.Slim` under MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65, beyond what the
/// tests over `Fixture.suites` cover.
@Suite("MLS.Slim under MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65")
struct PQSuiteTests {
	typealias Slim = MLS.Slim

	private let suite = MLS.CipherSuite.mlkem768Aes256Mldsa65

	private func commitContent(_ sent: Fixture.Sent) throws -> Slim.Commit {
		guard case .publicMessage(let message) = sent.message,
			case .commit(let commit) = message.content.content
		else { throw Fixture.Failure("not a public commit") }
		return commit
	}

	/// A path commit by `member` that replaces its signing identity.
	private func rotation(
		_ group: Slim.Group, _ member: Fixture.Member, to rotated: Fixture.Signer
	) throws -> Fixture.Sent {
		let current = member.sign
		let new = rotated.signingClosure
		return try Fixture.commit(
			group, member,
			newIdentity: MLS.NewSigningIdentity(
				credential: rotated.credential, signatureKey: rotated.publicKey),
			sign: { try $0.role == .framedContent ? current($0) : new($0) })
	}

	/// One application message each way, each under its sender's key.
	private func exchange(
		_ a: inout Slim.Group, _ alice: Fixture.Signer,
		_ b: inout Slim.Group, _ bob: Fixture.Signer
	) throws {
		let hello = try a.protect(
			alice.provider, applicationData: Data("hello".utf8),
			sign: alice.signingClosure)
		let atBob = try b.unprotect(bob.provider, message: hello)
		#expect(atBob.applicationData == Data("hello".utf8))
		#expect(atBob.senderSignatureKey == alice.publicKey)

		let reply = try b.protect(
			bob.provider, applicationData: Data("hi".utf8), sign: bob.signingClosure)
		let atAlice = try a.unprotect(alice.provider, message: reply)
		#expect(atAlice.applicationData == Data("hi".utf8))
		#expect(atAlice.senderSignatureKey == bob.publicKey)
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test(
		"a member added by a pathless commit joins from its Welcome, and both members then exchange messages and path commits, with and without a new signature key"
	)
	func lifecycle() throws {
		// Fixture.suites drops a suite the provider lacks, which would silently
		// drop this one from every parametrized test.
		#expect(Fixture.suites.contains(suite))
		let alice = try Fixture.member(suite)
		let bob = try Fixture.member(suite, identity: "bob")

		let added = try Fixture.commit(
			try alice.create(), alice, proposals: [Fixture.add(bob)],
			carrier: bob.carrier, path: false)
		#expect(try commitContent(added).path == nil)
		var a = added.after
		var b = try Fixture.joinWelcome(bob, added)
		#expect(b.context == a.context)
		try exchange(&a, alice.signer, &b, bob.signer)

		let fromAlice = try Fixture.commit(a, alice)
		#expect(try commitContent(fromAlice).path != nil)
		b = try Fixture.receive(b, bob, fromAlice).applied
		a = fromAlice.after
		#expect(b.context == a.context)

		let fromBob = try Fixture.commit(b, bob)
		a = try Fixture.receive(a, alice, fromBob).applied
		b = fromBob.after
		#expect(a.context == b.context)

		let rotated = try Fixture.Signer(suite, identity: "alice-2")
		let rotating = try rotation(a, alice, to: rotated)
		b = try Fixture.receive(b, bob, rotating).applied
		a = rotating.after
		#expect(b.context == a.context)

		let next = try Fixture.commit(a, alice, sign: rotated.signingClosure)
		b = try Fixture.receive(b, bob, next).applied
		a = next.after
		#expect(b.context == a.context)
		#expect(b.epoch == 5)
		try exchange(&a, rotated, &b, bob.signer)
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test(
		"a Welcome's tree names every key and signature by reference, and a joiner without the objects gets the missing references"
	)
	func welcomeLeavesAreReferences() throws {
		let alice = try Fixture.member(suite)
		let bob = try Fixture.member(suite, identity: "bob")
		let sent = try Fixture.commit(
			try alice.create(), alice, proposals: [Fixture.add(bob)],
			carrier: bob.carrier, path: false)
		let welcome = try #require(sent.sentWelcome).message
		let info = try Fixture.groupInfo(
			of: welcome, welcomeSecret: sent.welcome.inputs.welcomeSecret,
			provider: bob.provider)
		let tree = try #require(
			info.extensions.first {
				$0.type == Slim.Draft01.ExtensionType.slimRatchetTree
			})
		#expect(try Slim.decodeRatchetTree(tree.data) == sent.welcome.tree)

		let objects = sent.after.treeObjects()
		#expect(objects.hpkePublicKeys.count == 2)
		#expect(objects.signaturePublicKeys.count == 2)
		#expect(objects.credentials.count == 2)
		#expect(objects.signatures.count == 2)
		let inlineBytes =
			objects.hpkePublicKeys.map(\.data) + objects.signaturePublicKeys.map(\.data)
			+ objects.signatures.map(\.data)
			+ (try objects.credentials.map { try $0.mlsEncoded() })
		let welcomeBytes = try welcome.mlsEncoded()
		let infoBytes = try Fixture.encoded(info, in: .encrypted)
		for bytes in inlineBytes {
			#expect(welcomeBytes.range(of: bytes) == nil)
			#expect(infoBytes.range(of: bytes) == nil)
		}

		// Not the leaves' encryption keys, which a join does not need, nor the
		// GroupInfo's signature, which is inline.
		let leaves = [alice.keyPackage.leafNode, bob.keyPackage.leafNode]
		let expected = Set(
			leaves.flatMap {
				[
					Slim.ReferenceID($0.credentialRef),
					Slim.ReferenceID($0.signatureKeyRef),
					Slim.ReferenceID($0.signatureRef),
				]
			})
		#expect(expected.count == 6)
		#expect(throws: Slim.UnresolvedReferences(missing: expected)) {
			try Fixture.joinWelcome(bob, sent, carrier: Slim.LargeObjectCarrier())
		}
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test(
		"a KeyPackage re-encodes identically and its 48-byte references resolve to objects of the suite's sizes"
	)
	func keyPackageReferences() throws {
		let bob = try Fixture.member(suite, identity: "bob")
		let provider = bob.provider
		let bytes = try bob.keyPackage.mlsEncoded()
		let keyPackage = try Slim.KeyPackage(mlsEncoded: bytes)
		#expect(keyPackage == bob.keyPackage)
		#expect(try keyPackage.mlsEncoded() == bytes)

		let outer = keyPackage.outerKeyPackage
		let leaf = keyPackage.leafNode
		#expect(
			[
				outer.initKeyRef.value, leaf.encryptionKeyRef.value,
				leaf.signatureKeyRef.value, leaf.credentialRef.value,
				leaf.signatureRef.value,
			].map(\.count) == [48, 48, 48, 48, 48])

		let resolved = try Slim.ResolvedKeyPackage(
			resolving: keyPackage, from: Fixture.resolver(bob.carrier, using: provider),
			using: provider)
		#expect(resolved.initKey?.data.count == 1184)
		#expect(resolved.leaf.encryptionKey?.data.count == 1184)
		#expect(resolved.leaf.signatureKey == bob.signer.publicKey)
		#expect(resolved.leaf.signatureKey.data.count == 1952)
		#expect(resolved.leaf.credential == bob.signer.credential)
		#expect(resolved.leaf.signature.data.count == 3309)
	}

	/// Expected digests come from Python's hashlib, over the RefHash input
	/// assembled by hand.
	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test("references to objects of this suite's sizes match known answers")
	func referenceKnownAnswers() throws {
		let provider = try Fixture.provider(suite)
		func pattern(_ count: Int) -> Data { Data((0..<count).map { UInt8($0 % 251) }) }

		#expect(
			try Slim.HPKEPublicKeyRef.compute(
				for: MLS.HpkePublicKey(pattern(1184)), using: provider
			).value
				== Data(
					hex:
						"49faa0d2c83bc9a66a666c111007f8daa3e04ec3ed2cb950"
						+ "34f098bdbba32511c5c75098de28d34b4d30054af36dbee2"
				))
		#expect(
			try Slim.SignaturePublicKeyRef.compute(
				for: MLS.SignaturePublicKey(pattern(1952)), using: provider
			).value
				== Data(
					hex:
						"3eab3a3c8d154429da552ecc1e15904c0fd65aaba168b9bf"
						+ "e346b49f983a3a4d492ce632a0d001bfb2c81368bf933367"
				))
		#expect(
			try Slim.SignatureRef.compute(
				for: Slim.Signature(pattern(3309)), using: provider
			).value
				== Data(
					hex:
						"5e854da33e4bc1a078697804265fccd3361dd57bd2c353ee"
						+ "5a06775ede52f4464b062ce166a29b0ac68f24015a2377b1"
				))
		// An encrypted path secret: a 48-byte secret and a 16-byte tag.
		#expect(
			try Slim.HPKECiphertextRef.compute(
				for: MLS.HpkeCiphertext(
					kemOutput: pattern(1088), ciphertext: pattern(64)),
				using: provider
			).value
				== Data(
					hex:
						"9ce9175dbb0c9be1a1f2775e713338cb003830ef5cc08ac3"
						+ "d74cdd13747f734dccb32872bee7353cf32fe3f6a8bc9858"
				))
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test(
		"message and carrier sizes: KeyPackage, pathless Add commit, its Welcome, and a path commit with and without a new signature key"
	)
	func messageSizes() throws {
		typealias Size = SlimBenchmarkTests.Size
		func size(_ message: Slim.Message, _ carrier: Slim.LargeObjectCarrier) throws
			-> Size
		{
			Size(
				message: try message.mlsEncoded().count,
				carrier: try carrier.mlsEncoded().count)
		}
		let alice = try Fixture.member(suite)
		let bob = try Fixture.member(suite, identity: "bob")
		let added = try Fixture.commit(
			try alice.create(), alice, proposals: [Fixture.add(bob)],
			carrier: bob.carrier, path: false)
		let welcome = try #require(added.sentWelcome)
		let path = try Fixture.commit(added.after, alice)
		let rotating = try rotation(
			added.after, alice, to: Fixture.Signer(suite, identity: "alice-2"))

		let keyPackageSize = try size(.keyPackage(bob.keyPackage), bob.carrier)
		#expect(keyPackageSize == Size(message: 352, carrier: 7651))
		let addedSize = try size(added.message, added.carrier)
		#expect(addedSize == Size(message: 528, carrier: 10962))
		let welcomeSize = try size(.welcome(welcome.message), welcome.carrier)
		#expect(welcomeSize == Size(message: 5323, carrier: 5))
		let pathSize = try size(path.message, path.carrier)
		#expect(pathSize == Size(message: 595, carrier: 12121))
		let rotatingSize = try size(rotating.message, rotating.carrier)
		#expect(rotatingSize == Size(message: 595, carrier: 12123))
	}
}
