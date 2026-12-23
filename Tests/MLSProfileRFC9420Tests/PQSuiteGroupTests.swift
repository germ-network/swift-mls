import Crypto
import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import SecretBytes
import Testing

@testable import MLSProfileRFC9420

@Suite("Self-interop under MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65")
struct PQSuiteGroupTests {
	typealias Group = MLS.RFC9420.Group
	typealias Member = SelfInteropTests.Member

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	private static func member(
		_ name: String, _ provider: any MLS.CipherSuiteProvider
	) throws -> Member {
		let key = try MLDSA65.PrivateKey()
		let signingKey = try MLS.SignatureSecretKey(key.seedRepresentation)
		let signatureKey = MLS.SignaturePublicKey(key.publicKey.rawRepresentation)
		let (leafSecret, leafPublic) = try provider.hpkeGenerateKeyPair()
		let (initSecret, initPublic) = try provider.hpkeGenerateKeyPair()
		var leaf = MLS.RFC9420.LeafNode(
			encryptionKey: leafPublic, signatureKey: signatureKey,
			credential: .basic(identity: Data(name.utf8)),
			capabilities: .init(
				versions: [.mls10], cipherSuites: [.mlkem768Aes256Mldsa65],
				extensions: [], proposals: [], credentials: [.init(.basic)]),
			source: .keyPackage(.init(notBefore: 0, notAfter: .max)),
			extensions: [], signature: Data())
		leaf.signature = try MLS.signWithLabel(
			provider, privateKey: signingKey, label: "LeafNodeTBS",
			content: try leaf.toBeSigned(placement: .keyPackage))
		var keyPackage = MLS.RFC9420.KeyPackage(
			version: .mls10, cipherSuite: .mlkem768Aes256Mldsa65, initKey: initPublic,
			leafNode: leaf, extensions: [], signature: Data())
		keyPackage.signature = try MLS.signWithLabel(
			provider, privateKey: signingKey, label: "KeyPackageTBS",
			content: try keyPackage.toBeSigned())
		return Member(
			identity: Data(name.utf8), signingKey: signingKey,
			signatureKey: signatureKey, leafSecretKey: leafSecret,
			initSecretKey: initSecret, keyPackage: keyPackage)
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test("a three-member group converges across path commits and snapshot restore")
	func backbone() throws {
		let provider = try #require(
			SwiftCryptoProvider().cipherSuiteProvider(for: .mlkem768Aes256Mldsa65))
		let alice = try Self.member("alice", provider)
		let bob = try Self.member("bob", provider)
		let carol = try Self.member("carol", provider)

		var groupA = try Group.create(
			provider, groupID: provider.randomBytes(provider.hashSize),
			leafNode: alice.keyPackage.leafNode,
			leafSecretKey: alice.leafSecretKey,
			epochSecret: SecretBytes(randomByteCount: provider.hashSize),
			lifetimeCheck: .unchecked)

		let addBob = try groupA.commit(
			provider, proposals: [.proposal(.add(bob.keyPackage))],
			signingKey: alice.signingKey, randomness: .generate(provider))
		groupA = addBob.group
		var groupB = try Group.join(
			provider, welcome: try #require(addBob.welcome),
			credentials: bob.joinCredentials, psk: { _ in nil })
		SelfInteropTests.assertConverged(groupA, groupB)

		let bobUpdate = try groupB.commit(
			provider, proposals: [], signingKey: bob.signingKey,
			randomness: .generate(provider))
		groupB = bobUpdate.group
		try SelfInteropTests.processPrivate(&groupA, provider, bobUpdate.commit)
		SelfInteropTests.assertConverged(groupA, groupB)

		let addCarol = try groupA.commit(
			provider, proposals: [.proposal(.add(carol.keyPackage))],
			signingKey: alice.signingKey, randomness: .generate(provider))
		groupA = addCarol.group
		try SelfInteropTests.processPrivate(&groupB, provider, addCarol.commit)
		var groupC = try Group.join(
			provider, welcome: try #require(addCarol.welcome),
			credentials: carol.joinCredentials, psk: { _ in nil })
		SelfInteropTests.assertConverged(groupA, groupB)
		SelfInteropTests.assertConverged(groupA, groupC)

		let carolUpdate = try groupC.commit(
			provider, proposals: [], signingKey: carol.signingKey,
			randomness: .generate(provider))
		groupC = carolUpdate.group
		try SelfInteropTests.processPrivate(&groupA, provider, carolUpdate.commit)
		try SelfInteropTests.processPrivate(&groupB, provider, carolUpdate.commit)
		SelfInteropTests.assertConverged(groupA, groupC)
		SelfInteropTests.assertConverged(groupB, groupC)

		for group in [groupA, groupB, groupC] {
			let restored = try Group.restore(from: try group.archive(), provider)
			#expect(try restored.makeSnapshot() == (try group.makeSnapshot()))
		}

		var restoredB = try Group.restore(from: try groupB.archive(), provider)
		let aliceUpdate = try groupA.commit(
			provider, proposals: [], signingKey: alice.signingKey,
			randomness: .generate(provider))
		groupA = aliceUpdate.group
		try SelfInteropTests.processPrivate(&restoredB, provider, aliceUpdate.commit)
		SelfInteropTests.assertConverged(groupA, restoredB)
	}
}
