import Crypto
import Foundation
import MLSCodec
import SecretBytes

/// Backs `MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65` (0x0021,
/// draft-ietf-mls-pq-ciphersuites-08).
///
/// - KDF, AEAD and hash are suite 7's (HKDF-SHA384, AES-256-GCM, SHA-384),
///   reused by forwarding.
/// - HPKE is KEM 0x0041 from draft-ietf-hpke-pq-05 §3, base mode, assembled on
///   `HPKEProviderToolkit` because neither CryptoKit nor swift-crypto has an
///   ML-KEM-768 HPKE KEM.
/// - Signatures are pure ML-DSA-65 with an empty context.
///
/// Key storage:
/// - The HPKE secret key is stored as the 96-byte
///   `MLKEM768.PrivateKey.integrityCheckedRepresentation`: the 64-byte `d‖z`
///   seed followed by SHA3-256(ek). hpke-pq's own `Nsk` is the 64-byte seed
///   alone. The appended hash is this library's storage choice, so a
///   corrupted or mismatched key fails when it is loaded: the provider loads
///   from the seed prefix and compares the hash itself.
///   Where SecretBytes can compose bytes in place (Linux, and Apple OS 27+
///   when built with Xcode 27+), the form is built in zeroizing storage from
///   a seed drawn there (docs/adr/0001-seed-first-key-custody.md). Otherwise
///   it is read from `integrityCheckedRepresentation`, an unscrubbed copy
///   accepted as a known gap.
/// - The signature secret key is the 32-byte ML-DSA seed.
///
/// On Apple platforms `MLKEM768`/`MLDSA65` are CryptoKit's (OS 26+); on Linux
/// they are swift-crypto's, with no gate.
@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
struct MLKEM768MLDSA65CipherSuiteProvider: MLS.CipherSuiteProvider {
	var cipherSuite: MLS.CipherSuite { .mlkem768Aes256Mldsa65 }

	private let symmetric = SwiftCryptoCipherSuiteProvider(cipherSuite: .p384Aes256)

	var hashSize: Int { symmetric.hashSize }
	var aeadKeySize: Int { symmetric.aeadKeySize }
	var aeadNonceSize: Int { symmetric.aeadNonceSize }
	var hpkeSecretKeySize: Int? { 96 }

	func hash(_ data: Data) throws -> Data { try symmetric.hash(data) }

	func kdfExtract(salt: some ContiguousBytes, ikm: some ContiguousBytes) throws -> Data {
		try symmetric.kdfExtract(salt: salt, ikm: ikm)
	}
	func kdfExpand(prk: some ContiguousBytes, info: Data, length: Int) throws -> Data {
		try symmetric.kdfExpand(prk: prk, info: info, length: length)
	}
	func kdfExtractSecret(salt: some ContiguousBytes, ikm: some ContiguousBytes) throws
		-> SecretBytes
	{
		try symmetric.kdfExtractSecret(salt: salt, ikm: ikm)
	}
	func kdfExpandSecret(prk: some ContiguousBytes, info: Data, length: Int) throws
		-> SecretBytes
	{
		try symmetric.kdfExpandSecret(prk: prk, info: info, length: length)
	}

	func aeadSeal(key: Data, nonce: Data, aad: Data?, plaintext: Data) throws -> Data {
		try symmetric.aeadSeal(key: key, nonce: nonce, aad: aad, plaintext: plaintext)
	}
	func aeadOpen(key: Data, nonce: Data, aad: Data?, ciphertext: Data) throws -> Data {
		try symmetric.aeadOpen(key: key, nonce: nonce, aad: aad, ciphertext: ciphertext)
	}

	func sign(privateKey: MLS.SignatureSecretKey, content: Data) throws -> Data {
		let key: MLDSA65.PrivateKey
		do {
			key = try privateKey.data.withUnsafeBytes {
				try MLDSA65.PrivateKey(seedRepresentation: $0, publicKey: nil)
			}
		} catch {
			throw MLS.CryptoError.invalidKey
		}
		return try key.signature(for: content, context: Data())
	}

	func verify(publicKey: MLS.SignaturePublicKey, content: Data, signature: Data) throws
		-> Bool
	{
		let key: MLDSA65.PublicKey
		do {
			key = try MLDSA65.PublicKey(rawRepresentation: publicKey.data)
		} catch {
			throw MLS.CryptoError.invalidPublicKey
		}
		return key.isValidSignature(signature, for: content, context: Data())
	}

	func hpkeGenerateKeyPair() throws -> (MLS.HpkeSecretKey, MLS.HpkePublicKey) {
		try Self.keyPair(seed: SecretBytes(randomByteCount: Self.seedSize))
	}

	/// hpke-pq-05 §3 `DeriveKeyPair`: the 64-byte seed is
	/// `SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 64)` under the KEM
	/// `suite_id` (draft-ietf-hpke-hpke-06 §4.4). `ikm` and the derived seed
	/// pass through `Data`.
	func hpkeDeriveKeyPair(ikm: some ContiguousBytes) throws -> (
		MLS.HpkeSecretKey, MLS.HpkePublicKey
	) {
		let label = Data("DeriveKeyPair".utf8)
		let labeledIKM =
			ikm.withUnsafeBytes { Data($0) } + Data("HPKE-v1".utf8)
			+ MLS.hpkeKEMSuiteID(kemID: Self.kemID)
			+ Data([0, UInt8(label.count)]) + label
			+ Data([0, UInt8(Self.seedSize)])
		return try Self.keyPair(
			seed: SecretBytes(
				bytes: shake256(labeledIKM, outputByteCount: Self.seedSize)))
	}

	func hpkeSeal(publicKey: MLS.HpkePublicKey, info: Data, aad: Data?, plaintext: Data)
		throws -> (enc: Data, ciphertext: Data)
	{
		let encapsulation: KEM.EncapsulationResult
		do {
			encapsulation = try MLKEM768.PublicKey(rawRepresentation: publicKey.data)
				.encapsulate()
		} catch {
			throw MLS.CryptoError.invalidPublicKey
		}
		let (key, nonce) = try hpkeBaseModeKeySchedule(
			suiteID: Self.hpkeSuiteID, sharedSecret: encapsulation.sharedSecret,
			info: info)
		return (
			encapsulation.encapsulated,
			try aeadSeal(key: key, nonce: nonce, aad: aad, plaintext: plaintext)
		)
	}

	/// Every failure caused by the ciphertext side (`enc` of the wrong length
	/// or content, an AEAD failure) is `aeadOpenFailed`; only a bad secret key
	/// is `invalidKey`.
	func hpkeOpen(
		enc: Data, secretKey: MLS.HpkeSecretKey, info: Data, aad: Data?, ciphertext: Data
	) throws -> Data {
		let sharedSecret = try decapsulate(enc, secretKey: secretKey)
		let (key, nonce) = try hpkeBaseModeKeySchedule(
			suiteID: Self.hpkeSuiteID, sharedSecret: sharedSecret, info: info)
		return try aeadOpen(key: key, nonce: nonce, aad: aad, ciphertext: ciphertext)
	}

	/// hpke-pq-05 §3 `Decap`: the KEM shared secret alone, below the key
	/// schedule. Internal so the hpke-pq vectors, whose HPKE KDF/AEAD differ
	/// from this suite's, can check decapsulation directly.
	func decapsulate(_ enc: Data, secretKey: MLS.HpkeSecretKey) throws -> SecretBytes {
		let key = try Self.privateKey(from: secretKey)
		do {
			return try SecretBytes(bytes: key.decapsulate(enc))
		} catch {
			throw MLS.CryptoError.aeadOpenFailed
		}
	}

	// MARK: Key storage

	private static let kemID: UInt16 = 0x0041
	private static let seedSize = 64
	private static let publicKeyHashSize = 32
	private static let hpkeSuiteID = MLS.hpkeSuiteID(
		kemID: kemID, kdfID: 0x0002, aeadID: 0x0002)

	private static func keyPair(seed: SecretBytes) throws -> (
		MLS.HpkeSecretKey, MLS.HpkePublicKey
	) {
		let key = try seed.withUnsafeBytes {
			try MLKEM768.PrivateKey(seedRepresentation: $0, publicKey: nil)
		}
		let publicKey = key.publicKey.rawRepresentation
		let stored = try storedSecretKey(
			seed: seed, key: key, publicKeyHash: SHA3_256.hash(data: publicKey))
		return (try MLS.HpkeSecretKey(stored), MLS.HpkePublicKey(publicKey))
	}

	/// The 96-byte stored form, `seed ‖ SHA3-256(ek)`, which is also
	/// `key.integrityCheckedRepresentation`. It is composed in zeroizing
	/// storage where `SecretBytes` can do so, and read from the platform key
	/// otherwise.
	///
	/// The span is filled byte by byte: `append(_:)` is the member available
	/// on every toolchain this package builds with, and only the seed's raw
	/// buffer, not the span, is captured by a closure.
	private static func storedSecretKey(
		seed: SecretBytes, key: MLKEM768.PrivateKey, publicKeyHash: SHA3_256.Digest
	) throws -> SecretBytes {
		#if canImport(CryptoKit, _version: 383) && compiler(>=6.4)
			if #available(macOS 27, iOS 27, tvOS 27, watchOS 27, visionOS 27, *) {
				return seed.withUnsafeBytes { seedBytes in
					SecretBytes(byteCount: seedSize + publicKeyHashSize) {
						span in
						for byte in seedBytes { span.append(byte) }
						for byte in publicKeyHash { span.append(byte) }
					}
				}
			}
			return try SecretBytes(bytes: key.integrityCheckedRepresentation)
		#elseif canImport(CryptoKit)
			return try SecretBytes(bytes: key.integrityCheckedRepresentation)
		#else
			return seed.withUnsafeBytes { seedBytes in
				SecretBytes(byteCount: seedSize + publicKeyHashSize) { span in
					for byte in seedBytes { span.append(byte) }
					for byte in publicKeyHash { span.append(byte) }
				}
			}
		#endif
	}

	/// Loads from the 64-byte seed prefix and checks the stored
	/// SHA3-256(ek) suffix here, rather than through swift-crypto's
	/// `integrityCheckedRepresentation:` initializer, which copies the seed
	/// into `Data` several times on Linux.
	private static func privateKey(from secretKey: MLS.HpkeSecretKey) throws
		-> MLKEM768.PrivateKey
	{
		try secretKey.data.withUnsafeBytes { stored in
			guard stored.count == seedSize + publicKeyHashSize else {
				throw MLS.CryptoError.invalidKey
			}
			let key: MLKEM768.PrivateKey
			do {
				key = try MLKEM768.PrivateKey(
					seedRepresentation: UnsafeRawBufferPointer(
						rebasing: stored[..<seedSize]),
					publicKey: nil)
			} catch {
				throw MLS.CryptoError.invalidKey
			}
			let expected = SHA3_256.hash(data: key.publicKey.rawRepresentation)
			guard expected.elementsEqual(stored[seedSize...]) else {
				throw MLS.CryptoError.invalidKey
			}
			return key
		}
	}
}
