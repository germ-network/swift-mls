import Crypto
import Foundation
import MLSCodec
import MLSVectorSupport
import SecretBytes
import Testing

@testable import MLSCrypto

@Suite("MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65 provider")
struct MLKEM768MLDSA65ProviderTests {
	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	private static var provider: MLKEM768MLDSA65CipherSuiteProvider {
		MLKEM768MLDSA65CipherSuiteProvider()
	}

	/// The literal `HPKE ‖ 0x0041 ‖ 0x0002 ‖ 0x0002`, written out so a mistake in
	/// the provider's own suite_id construction cannot cancel out.
	private static let literalSuiteID = Data([
		0x48, 0x50, 0x4b, 0x45, 0x00, 0x41, 0x00, 0x02, 0x00, 0x02,
	])

	private static func vector() throws -> HpkePqVector {
		try #require(
			try VectorFile.load("hpke-pq", as: [HpkePqVector].self).first {
				$0.kemID == 0x41 && $0.kdfID == 1 && $0.aeadID == 1
			})
	}

	/// The 96-byte stored form: `skRm ‖ SHA3-256(pkRm)`.
	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	private static func storedKey(seed: Data, publicKey: Data) -> Data {
		seed + Data(SHA3_256.hash(data: publicKey))
	}

	private static func isOpenFailed(_ error: any Error) -> Bool {
		if case MLS.CryptoError.aeadOpenFailed = error { return true }
		return false
	}

	private static func isInvalidKey(_ error: any Error) -> Bool {
		if case MLS.CryptoError.invalidKey = error { return true }
		return false
	}

	private static func isInvalidPublicKey(_ error: any Error) -> Bool {
		if case MLS.CryptoError.invalidPublicKey = error { return true }
		return false
	}

	/// An HPKE base-mode seal built only from CryptoKit/swift-crypto
	/// primitives and the literal suite_id.
	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	private static func independentSeal(
		to publicKey: Data, info: Data, aad: Data, plaintext: Data
	) throws -> (enc: Data, ciphertext: Data) {
		let encapsulation = try MLKEM768.PublicKey(rawRepresentation: publicKey)
			.encapsulate()
		let (key, nonce) = try provider.hpkeBaseModeKeySchedule(
			suiteID: literalSuiteID, sharedSecret: encapsulation.sharedSecret,
			info: info)
		let sealed = try AES.GCM.seal(
			plaintext, using: SymmetricKey(data: key),
			nonce: AES.GCM.Nonce(data: nonce), authenticating: aad)
		return (encapsulation.encapsulated, sealed.ciphertext + sealed.tag)
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	private static func independentOpen(
		enc: Data, secretKey: MLS.HpkeSecretKey, info: Data, aad: Data, ciphertext: Data
	) throws -> Data {
		let seed = secretKey.data.withUnsafeBytes { Data($0.prefix(64)) }
		let sharedSecret = try MLKEM768.PrivateKey(seedRepresentation: seed, publicKey: nil)
			.decapsulate(enc)
		let (key, nonce) = try provider.hpkeBaseModeKeySchedule(
			suiteID: literalSuiteID, sharedSecret: sharedSecret, info: info)
		return try AES.GCM.open(
			AES.GCM.SealedBox(
				nonce: AES.GCM.Nonce(data: nonce),
				ciphertext: ciphertext.dropLast(16),
				tag: ciphertext.suffix(16)),
			using: SymmetricKey(data: key), authenticating: aad)
	}

	/// Opens `sealed` with the given overrides; defaults are the seal's own
	/// `info` and `aad`.
	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	private static func open(
		_ sealed: (enc: Data, ciphertext: Data), key: MLS.HpkeSecretKey, enc: Data? = nil,
		info: Data = Data("info".utf8), aad: Data = Data("aad".utf8),
		ciphertext: Data? = nil
	) throws -> Data {
		try provider.hpkeOpen(
			enc: enc ?? sealed.enc, secretKey: key, info: info, aad: aad,
			ciphertext: ciphertext ?? sealed.ciphertext)
	}

	// MARK: HPKE (KEM 0x0041)

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test("DeriveKeyPair matches hpke-pq's ML-KEM-768 ikmR → (skRm seed, pkRm)")
	func deriveKeyPairMatchesHpkePqVector() throws {
		let vector = try Self.vector()
		let (secretKey, publicKey) = try Self.provider.hpkeDeriveKeyPair(
			ikm: vector.ikmR.bytes)
		#expect(publicKey.data == vector.pkRm.bytes)

		let stored = secretKey.data.withUnsafeBytes { Data($0) }
		#expect(stored.count == 96)
		#expect(stored.prefix(64) == vector.skRm.bytes)
		#expect(stored.suffix(32) == Data(SHA3_256.hash(data: vector.pkRm.bytes)))
		let reference = try MLKEM768.PrivateKey(
			seedRepresentation: vector.skRm.bytes, publicKey: nil)
		#expect(stored == reference.integrityCheckedRepresentation)
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test("Decap matches hpke-pq's ML-KEM-768 enc → shared_secret")
	func decapsulationMatchesHpkePqVector() throws {
		let vector = try Self.vector()
		let secretKey = try MLS.HpkeSecretKey(
			Self.storedKey(seed: vector.skRm.bytes, publicKey: vector.pkRm.bytes))
		let sharedSecret = try Self.provider.decapsulate(
			vector.enc.bytes, secretKey: secretKey)
		#expect(sharedSecret.withUnsafeBytes { Data($0) } == vector.sharedSecret.bytes)
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test(
		"seal and open interoperate with an independent base-mode HPKE under the literal suite_id HPKE‖0041‖0002‖0002, non-empty info and aad"
	)
	func sealOpenMatchIndependentLiteralSuiteID() throws {
		let info = Data("info".utf8)
		let aad = Data("aad".utf8)
		let plaintext = Data("an HPKE plaintext".utf8)
		let (secretKey, publicKey) = try Self.provider.hpkeGenerateKeyPair()

		let independent = try Self.independentSeal(
			to: publicKey.data, info: info, aad: aad, plaintext: plaintext)
		let opened = try Self.provider.hpkeOpen(
			enc: independent.enc, secretKey: secretKey, info: info, aad: aad,
			ciphertext: independent.ciphertext)
		#expect(opened == plaintext)

		let sealed = try Self.provider.hpkeSeal(
			publicKey: publicKey, info: info, aad: aad, plaintext: plaintext)
		#expect(sealed.enc.count == 1088)
		let independentlyOpened = try Self.independentOpen(
			enc: sealed.enc, secretKey: secretKey, info: info, aad: aad,
			ciphertext: sealed.ciphertext)
		#expect(independentlyOpened == plaintext)
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test("seal/open round-trips for generated and derived key pairs")
	func sealOpenRoundTrips() throws {
		let derived = try Self.provider.hpkeDeriveKeyPair(
			ikm: Data(repeating: 7, count: 32))
		let pairs = [try Self.provider.hpkeGenerateKeyPair(), derived]
		for (secretKey, publicKey) in pairs {
			#expect(publicKey.data.count == 1184)
			for (info, aad, plaintext) in [
				(Data(), nil, Data()),
				(Data("info".utf8), Data("aad".utf8), Data("plaintext".utf8)),
			] as [(Data, Data?, Data)] {
				let sealed = try Self.provider.hpkeSeal(
					publicKey: publicKey, info: info, aad: aad,
					plaintext: plaintext)
				let opened = try Self.provider.hpkeOpen(
					enc: sealed.enc, secretKey: secretKey, info: info, aad: aad,
					ciphertext: sealed.ciphertext)
				#expect(opened == plaintext)
			}
		}
		let (_, again) = try Self.provider.hpkeDeriveKeyPair(
			ikm: Data(repeating: 7, count: 32))
		#expect(again == derived.1)
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test(
		"open fails for a tampered ciphertext, a tampered or wrong-length enc, or another key"
	)
	func openRejectsTamperingAndWrongKey() throws {
		let (secretKey, publicKey) = try Self.provider.hpkeGenerateKeyPair()
		let (otherKey, _) = try Self.provider.hpkeGenerateKeyPair()
		let info = Data("info".utf8)
		let aad = Data("aad".utf8)
		let sealed = try Self.provider.hpkeSeal(
			publicKey: publicKey, info: info, aad: aad, plaintext: Data("secret".utf8))

		let opened = try Self.open(sealed, key: secretKey)
		#expect(opened == Data("secret".utf8))

		var tamperedCiphertext = sealed.ciphertext
		tamperedCiphertext[tamperedCiphertext.startIndex] ^= 1
		var tamperedEnc = sealed.enc
		tamperedEnc[tamperedEnc.startIndex] ^= 1
		#expect {
			try Self.open(sealed, key: secretKey, ciphertext: tamperedCiphertext)
		} throws: {
			Self.isOpenFailed($0)
		}
		#expect { try Self.open(sealed, key: secretKey, enc: tamperedEnc) } throws: {
			Self.isOpenFailed($0)
		}
		#expect {
			try Self.open(sealed, key: secretKey, enc: sealed.enc.dropLast())
		} throws: { Self.isOpenFailed($0) }
		#expect {
			try Self.open(sealed, key: secretKey, enc: sealed.enc + Data([0]))
		} throws: { Self.isOpenFailed($0) }
		#expect { try Self.open(sealed, key: secretKey, enc: Data()) } throws: {
			Self.isOpenFailed($0)
		}
		#expect { try Self.open(sealed, key: otherKey) } throws: { Self.isOpenFailed($0) }
		#expect {
			try Self.open(sealed, key: secretKey, info: Data("other".utf8))
		} throws: { Self.isOpenFailed($0) }
		#expect { try Self.open(sealed, key: secretKey, aad: Data("other".utf8)) } throws: {
			Self.isOpenFailed($0)
		}
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test("a secret key whose public-key hash does not match its seed fails to load")
	func openRejectsMismatchedIntegrityHash() throws {
		let (secretKey, publicKey) = try Self.provider.hpkeGenerateKeyPair()
		let (otherKey, _) = try Self.provider.hpkeGenerateKeyPair()
		let sealed = try Self.provider.hpkeSeal(
			publicKey: publicKey, info: Data(), aad: nil, plaintext: Data("secret".utf8)
		)
		let stored = secretKey.data.withUnsafeBytes { Data($0) }
		let otherStored = otherKey.data.withUnsafeBytes { Data($0) }
		#expect(stored.count == 96)
		let opened = try Self.provider.hpkeOpen(
			enc: sealed.enc, secretKey: secretKey, info: Data(), aad: nil,
			ciphertext: sealed.ciphertext)
		#expect(opened == Data("secret".utf8))

		var corruptedHash = stored
		corruptedHash[95] ^= 1
		var corruptedSeed = stored
		corruptedSeed[0] ^= 1
		let mismatches = [
			corruptedHash,
			corruptedSeed,
			stored.prefix(64) + otherStored.suffix(32),
			otherStored.prefix(64) + stored.suffix(32),
			stored.prefix(64) + Data(repeating: 0, count: 32),
			stored.dropLast(),
			stored + Data([0]),
			stored.prefix(64),
		]
		for bad in mismatches {
			let badKey = try MLS.HpkeSecretKey(Data(bad))
			#expect {
				try Self.provider.hpkeOpen(
					enc: sealed.enc, secretKey: badKey, info: Data(), aad: nil,
					ciphertext: sealed.ciphertext)
			} throws: {
				Self.isInvalidKey($0)
			}
			#expect {
				try Self.provider.decapsulate(sealed.enc, secretKey: badKey)
			} throws: {
				Self.isInvalidKey($0)
			}
		}
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test("a public key of the wrong length is rejected at validation and seal")
	func rejectsMalformedPublicKey() throws {
		let (_, publicKey) = try Self.provider.hpkeGenerateKeyPair()
		try Self.provider.validateHpkePublicKey(publicKey)
		for length in [0, 32, 1183, 1185, 1568] {
			let bad = MLS.HpkePublicKey(
				length <= publicKey.data.count
					? Data(publicKey.data.prefix(length))
					: publicKey.data
						+ Data(
							repeating: 0,
							count: length - publicKey.data.count))
			#expect { try Self.provider.validateHpkePublicKey(bad) } throws: {
				Self.isInvalidPublicKey($0)
			}
			#expect {
				try Self.provider.hpkeSeal(
					publicKey: bad, info: Data(), aad: nil, plaintext: Data())
			} throws: {
				Self.isInvalidPublicKey($0)
			}
		}
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test(
		"a right-length public key failing the ML-KEM encapsulation-key check is rejected at validation and seal"
	)
	func rejectsOutOfRangePublicKeyCoefficients() throws {
		// FIPS 203 §7.2 encapsulation-key check: every 12-bit coefficient must
		// be below q = 3329, so 0xFFF is out of range.
		let vector = try Self.vector()
		var bytes = vector.pkRm.bytes
		#expect(bytes.count == 1184)
		bytes[bytes.startIndex] = 0xFF
		bytes[bytes.startIndex + 1] |= 0x0F
		let bad = MLS.HpkePublicKey(bytes)
		try Self.provider.validateHpkePublicKey(MLS.HpkePublicKey(vector.pkRm.bytes))
		#expect { try Self.provider.validateHpkePublicKey(bad) } throws: {
			Self.isInvalidPublicKey($0)
		}
		#expect {
			try Self.provider.hpkeSeal(
				publicKey: bad, info: Data(), aad: nil, plaintext: Data())
		} throws: {
			Self.isInvalidPublicKey($0)
		}
	}

	// MARK: Signatures (ML-DSA-65)

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test("sign/verify round-trips from a 32-byte seed and the encoded public key")
	func signVerifyRoundTrips() throws {
		Issue.record("pending")
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test(
		"signatures are pure ML-DSA with an empty context, and verify rejects a non-empty-context signature"
	)
	func signaturesUseEmptyContext() throws {
		Issue.record("pending")
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test("verify returns false for tampered content or signature")
	func verifyRejectsTampering() throws {
		Issue.record("pending")
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test(
		"malformed keys throw: a wrong-length public key on verify, a wrong-length seed on sign"
	)
	func malformedKeysThrow() throws {
		Issue.record("pending")
	}

	// MARK: Offering

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test(
		"SwiftCryptoProvider offers 0x0021 with suite-7 symmetric sizes and a 96-byte HPKE secret key"
	)
	func offeredWithExpectedSizes() throws {
		Issue.record("pending")
	}

	@Test(
		"every suite SwiftCryptoProvider lists resolves, and 0x0021 is listed exactly when it resolves"
	)
	func supportedListMatchesDispatch() throws {
		Issue.record("pending")
	}
}
