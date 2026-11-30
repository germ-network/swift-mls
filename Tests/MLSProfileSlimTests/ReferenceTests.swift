import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import Testing

@Suite("SlimMLS references (draft-robert-mls-slim-01 §4)")
struct ReferenceTests {
	typealias Slim = MLS.Slim

	@Test("each kind's label is -01 §4 Table 1's, verbatim", .pending)
	func labelsMatchTable1() {
		let expected: [Slim.ReferenceKind: String] = [
			.hpkePublicKey: "MLS 1.0 SlimMLS HPKEPublicKey",
			.signaturePublicKey: "MLS 1.0 SlimMLS SignaturePublicKey",
			.credential: "MLS 1.0 SlimMLS Credential",
			.hpkeCiphertext: "MLS 1.0 SlimMLS HPKECiphertext",
			.signature: "MLS 1.0 SlimMLS Signature",
			.keyPackage: "MLS 1.0 SlimMLS KeyPackage Reference",
		]
		for kind in Slim.ReferenceKind.allCases {
			#expect(kind.label == expected[kind])
		}
	}

	/// Pins this package's reading of "Inputs are TLS-encoded": the RefHash
	/// value is Encode(HPKEPublicKey), length prefix included. Expected
	/// digests were computed independently (Python hashlib) over
	/// `0x1d ‖ label ‖ 0x21 ‖ 0x20 ‖ 00…1f`.
	@Test(
		"HPKEPublicKeyRef known answer, length-prefixed input", .pending,
		arguments: [
			(
				UInt16(0x0001),
				"104dcf392666b6b229c204de6d6e4067298cb8efe3985498df3a426470f2e317"
			),
			(
				UInt16(0x0007),
				"c2766522a7a5b49bbe9a00d6e5712b8a4982f03e1fac4e9b5db995c364484fa2"
					+ "8e94ecced95b44d0e87ef566b86731e9"
			),
		])
	func hpkePublicKeyRefKnownAnswer(suite: UInt16, expectedHex: String) throws {
		let provider = try Fixture.provider(.init(id: suite))
		let key = MLS.HpkePublicKey(Data(0..<32))
		let ref = try Slim.HPKEPublicKeyRef.compute(for: key, using: provider)
		#expect(ref.value == Data(hex: expectedHex))
	}

	@Test(
		"every ref is RefHash(kind label, Encode(object))", .pending,
		arguments: Fixture.suites)
	func refIsRefHashOfEncoding(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		let credential = MLS.Credential.basic(identity: Data("alice".utf8))
		let ciphertext = MLS.HpkeCiphertext(kemOutput: Data([1, 2]), ciphertext: Data([3]))
		let signature = Slim.Signature(Data([9, 9, 9]))
		let signatureKey = MLS.SignaturePublicKey(Data([7, 7]))

		#expect(
			try Slim.CredentialRef.compute(for: credential, using: provider).value
				== MLS.refHash(
					provider, label: "MLS 1.0 SlimMLS Credential",
					value: credential.mlsEncoded()))
		#expect(
			try Slim.HPKECiphertextRef.compute(for: ciphertext, using: provider).value
				== MLS.refHash(
					provider, label: "MLS 1.0 SlimMLS HPKECiphertext",
					value: ciphertext.mlsEncoded()))
		#expect(
			try Slim.SignatureRef.compute(for: signature, using: provider).value
				== MLS.refHash(
					provider, label: "MLS 1.0 SlimMLS Signature",
					value: signature.mlsEncoded()))
		#expect(
			try Slim.SignaturePublicKeyRef.compute(for: signatureKey, using: provider)
				.value
				== MLS.refHash(
					provider, label: "MLS 1.0 SlimMLS SignaturePublicKey",
					value: signatureKey.mlsEncoded()))
	}

	@Test("a ref is Nh bytes for its suite", .pending, arguments: Fixture.suites)
	func refLengthIsHashSize(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		let ref = try Slim.HPKEPublicKeyRef.compute(
			for: MLS.HpkePublicKey(Data([1])), using: provider)
		#expect(ref.value.count == provider.hashSize)
	}

	/// No key-length assumption: a hybrid PQ key is far larger than a
	/// classical one.
	@Test("a hybrid-PQ-sized key references, carries and resolves", .pending)
	func largeKey() throws {
		let provider = try Fixture.provider(.init(id: 0x0001))
		let key = MLS.HpkePublicKey(Data(repeating: 0xA5, count: 1_600))
		let ref = try Slim.HPKEPublicKeyRef.compute(for: key, using: provider)
		#expect(ref.value.count == 32)
		let carrier = try Slim.LargeObjectCarrier(
			mlsEncoded: Slim.LargeObjectCarrier(hpkePublicKeys: [key]).mlsEncoded())
		var resolver = Slim.LargeObjectResolver()
		try resolver.add(carrier, using: provider)
		#expect(resolver.resolve(ref, using: provider) == .resolved(key))
	}

	@Test("Ref encodes as opaque<V> and round-trips", .pending)
	func refWireForm() throws {
		let ref = Slim.SignatureRef(Data([0xAB, 0xCD]))
		#expect(try ref.mlsEncoded() == Data([0x02, 0xAB, 0xCD]))
		#expect(try Slim.SignatureRef(mlsEncoded: ref.mlsEncoded()) == ref)
	}

	@Test("Signature encodes as opaque<V>", .pending)
	func signatureWireForm() throws {
		let signature = Slim.Signature(Data([0x01, 0x02, 0x03]))
		#expect(try signature.mlsEncoded() == Data([0x03, 0x01, 0x02, 0x03]))
		#expect(try Slim.Signature(mlsEncoded: signature.mlsEncoded()) == signature)
	}
}
