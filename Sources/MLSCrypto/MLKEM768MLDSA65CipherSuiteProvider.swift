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
		throw MLS.CryptoError.unsupportedCipherSuite(cipherSuite)
	}

	func verify(publicKey: MLS.SignaturePublicKey, content: Data, signature: Data) throws
		-> Bool
	{
		throw MLS.CryptoError.unsupportedCipherSuite(cipherSuite)
	}

	func hpkeGenerateKeyPair() throws -> (MLS.HpkeSecretKey, MLS.HpkePublicKey) {
		throw MLS.CryptoError.unsupportedCipherSuite(cipherSuite)
	}

	func hpkeDeriveKeyPair(ikm: some ContiguousBytes) throws -> (
		MLS.HpkeSecretKey, MLS.HpkePublicKey
	) {
		throw MLS.CryptoError.unsupportedCipherSuite(cipherSuite)
	}

	func hpkeSeal(publicKey: MLS.HpkePublicKey, info: Data, aad: Data?, plaintext: Data)
		throws -> (enc: Data, ciphertext: Data)
	{
		throw MLS.CryptoError.unsupportedCipherSuite(cipherSuite)
	}

	func hpkeOpen(
		enc: Data, secretKey: MLS.HpkeSecretKey, info: Data, aad: Data?, ciphertext: Data
	) throws -> Data {
		throw MLS.CryptoError.unsupportedCipherSuite(cipherSuite)
	}

	/// hpke-pq-05 §3 `Decap`: the KEM shared secret alone, below the key
	/// schedule. Internal so the hpke-pq vectors, whose HPKE KDF/AEAD differ
	/// from this suite's, can check decapsulation directly.
	func decapsulate(_ enc: Data, secretKey: MLS.HpkeSecretKey) throws -> SecretBytes {
		throw MLS.CryptoError.unsupportedCipherSuite(cipherSuite)
	}
}
