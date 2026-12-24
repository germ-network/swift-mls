import Foundation
import MLSCodec
import MLSCrypto
import SecretBytes

/// Forwards to `inner`, but every AEAD seal throws: the step of framing a
/// private message that follows deriving its key.
struct FailingSealProvider: MLS.CipherSuiteProvider {
	struct SealFailed: Error {}

	let inner: any MLS.CipherSuiteProvider

	var cipherSuite: MLS.CipherSuite { inner.cipherSuite }
	var hashSize: Int { inner.hashSize }
	var aeadKeySize: Int { inner.aeadKeySize }
	var aeadNonceSize: Int { inner.aeadNonceSize }
	var hpkeSecretKeySize: Int? { inner.hpkeSecretKeySize }

	func randomBytes(_ count: Int) -> Data { inner.randomBytes(count) }
	func hash(_ data: Data) throws -> Data { try inner.hash(data) }

	func kdfExtract(salt: some ContiguousBytes, ikm: some ContiguousBytes) throws
		-> Data
	{
		try inner.kdfExtract(salt: salt, ikm: ikm)
	}
	func kdfExpand(prk: some ContiguousBytes, info: Data, length: Int) throws -> Data {
		try inner.kdfExpand(prk: prk, info: info, length: length)
	}
	func kdfExtractSecret(salt: some ContiguousBytes, ikm: some ContiguousBytes) throws
		-> SecretBytes
	{
		try inner.kdfExtractSecret(salt: salt, ikm: ikm)
	}
	func kdfExpandSecret(prk: some ContiguousBytes, info: Data, length: Int) throws
		-> SecretBytes
	{
		try inner.kdfExpandSecret(prk: prk, info: info, length: length)
	}

	func sign(privateKey: MLS.SignatureSecretKey, content: Data) throws -> Data {
		try inner.sign(privateKey: privateKey, content: content)
	}
	func verify(publicKey: MLS.SignaturePublicKey, content: Data, signature: Data)
		throws
		-> Bool
	{
		try inner.verify(
			publicKey: publicKey, content: content, signature: signature)
	}

	func validateHpkePublicKey(_ publicKey: MLS.HpkePublicKey) throws {
		try inner.validateHpkePublicKey(publicKey)
	}

	func aeadSeal(key: Data, nonce: Data, aad: Data?, plaintext: Data) throws -> Data {
		throw SealFailed()
	}
	func aeadOpen(key: Data, nonce: Data, aad: Data?, ciphertext: Data) throws -> Data {
		try inner.aeadOpen(key: key, nonce: nonce, aad: aad, ciphertext: ciphertext)
	}

	func hpkeGenerateKeyPair() throws -> (MLS.HpkeSecretKey, MLS.HpkePublicKey) {
		try inner.hpkeGenerateKeyPair()
	}
	func hpkeSeal(publicKey: MLS.HpkePublicKey, info: Data, aad: Data?, plaintext: Data)
		throws -> (enc: Data, ciphertext: Data)
	{
		try inner.hpkeSeal(
			publicKey: publicKey, info: info, aad: aad, plaintext: plaintext)
	}
	func hpkeOpen(
		enc: Data, secretKey: MLS.HpkeSecretKey, info: Data, aad: Data?,
		ciphertext: Data
	) throws -> Data {
		try inner.hpkeOpen(
			enc: enc, secretKey: secretKey, info: info, aad: aad,
			ciphertext: ciphertext)
	}
	func hpkeDeriveKeyPair(ikm: some ContiguousBytes) throws -> (
		MLS.HpkeSecretKey, MLS.HpkePublicKey
	) {
		try inner.hpkeDeriveKeyPair(ikm: ikm)
	}
}
