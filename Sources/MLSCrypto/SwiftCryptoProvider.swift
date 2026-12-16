import Crypto
import Foundation
import MLSCodec
import SecretBytes

/// The default `MLS.CryptoProvider`, backing the suites swift-crypto can
/// build: 1, 2, 3, 5, 7, plus the provisional PQ suite 0x0021 where ML-KEM and
/// ML-DSA are available (macOS/iOS/tvOS/watchOS/visionOS 26, and Linux).
/// Suites 4 and 6 need Ed448/X448, which swift-crypto has on no platform; an
/// adopter who needs those, or another PQ suite, supplies their own
/// `CipherSuiteProvider`.
public struct SwiftCryptoProvider: MLS.CryptoProvider {
	public init() {}

	public var supportedCipherSuites: [MLS.CipherSuite] {
		var suites: [MLS.CipherSuite] = [
			.curve25519Aes128, .p256Aes128, .curve25519ChaCha, .p521Aes256, .p384Aes256,
		]
		if #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) {
			suites.append(.mlkem768Aes256Mldsa65)
		}
		return suites
	}

	public func cipherSuiteProvider(for suite: MLS.CipherSuite) -> (
		any MLS.CipherSuiteProvider
	)? {
		guard supportedCipherSuites.contains(suite) else { return nil }
		if suite == .mlkem768Aes256Mldsa65 {
			if #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) {
				return MLKEM768MLDSA65CipherSuiteProvider()
			}
			return nil
		}
		return SwiftCryptoCipherSuiteProvider(cipherSuite: suite)
	}
}

struct SwiftCryptoCipherSuiteProvider: MLS.CipherSuiteProvider {
	let cipherSuite: MLS.CipherSuite

	var hashSize: Int {
		switch cipherSuite {
		case .curve25519Aes128, .p256Aes128, .curve25519ChaCha: 32
		case .p384Aes256: 48
		case .p521Aes256: 64
		default: 0
		}
	}

	func hash(_ data: Data) throws -> Data {
		switch cipherSuite {
		case .curve25519Aes128, .p256Aes128, .curve25519ChaCha:
			Data(SHA256.hash(data: data))
		case .p384Aes256: Data(SHA384.hash(data: data))
		case .p521Aes256: Data(SHA512.hash(data: data))
		default: throw MLS.CryptoError.unsupportedCipherSuite(cipherSuite)
		}
	}

	/// The suite's HKDF-Extract, normalized to a `SymmetricKey` (zeroizing)
	/// so both the `Data` and `SecretBytes` forms build from one code path.
	/// The extract output is a MAC, itself `ContiguousBytes`; wrapping it in
	/// `SymmetricKey` copies its bytes into zeroizing storage with no `Data`
	/// in between, so the secret form that follows never touches an
	/// unprotected buffer.
	private func hkdfExtractKey(salt: UnsafeRawBufferPointer, ikm: UnsafeRawBufferPointer)
		throws
		-> SymmetricKey
	{
		switch cipherSuite {
		case .curve25519Aes128, .p256Aes128, .curve25519ChaCha:
			SymmetricKey(
				data: HKDF<SHA256>.extract(
					inputKeyMaterial: SymmetricKey(data: ikm), salt: salt))
		case .p384Aes256:
			SymmetricKey(
				data: HKDF<SHA384>.extract(
					inputKeyMaterial: SymmetricKey(data: ikm), salt: salt))
		case .p521Aes256:
			SymmetricKey(
				data: HKDF<SHA512>.extract(
					inputKeyMaterial: SymmetricKey(data: ikm), salt: salt))
		default: throw MLS.CryptoError.unsupportedCipherSuite(cipherSuite)
		}
	}

	/// The suite's HKDF-Expand, as HKDF's own `SymmetricKey` (zeroizing) —
	/// the shared path behind `kdfExpand` and `kdfExpandSecret`.
	private func hkdfExpandKey(prk: UnsafeRawBufferPointer, info: Data, length: Int) throws
		-> SymmetricKey
	{
		switch cipherSuite {
		case .curve25519Aes128, .p256Aes128, .curve25519ChaCha:
			HKDF<SHA256>.expand(
				pseudoRandomKey: SymmetricKey(data: prk), info: info,
				outputByteCount: length)
		case .p384Aes256:
			HKDF<SHA384>.expand(
				pseudoRandomKey: SymmetricKey(data: prk), info: info,
				outputByteCount: length)
		case .p521Aes256:
			HKDF<SHA512>.expand(
				pseudoRandomKey: SymmetricKey(data: prk), info: info,
				outputByteCount: length)
		default: throw MLS.CryptoError.unsupportedCipherSuite(cipherSuite)
		}
	}

	/// `salt`/`ikm` are `some ContiguousBytes` so a zeroizing secret type can
	/// be passed without copying its bytes into a `Data` first — the
	/// `UnsafeRawBufferPointer` a `withUnsafeBytes` yields satisfies both
	/// `ContiguousBytes` and the `DataProtocol`/`ContiguousBytes` HKDF wants,
	/// so this borrows rather than copies on the way in. The `Data` result is
	/// for outputs that genuinely become `Data` (a `mac` tag); the
	/// retained-secret path uses `kdfExtractSecret`.
	func kdfExtract(salt: some ContiguousBytes, ikm: some ContiguousBytes) throws -> Data {
		try salt.withUnsafeBytes { salt in
			try ikm.withUnsafeBytes { ikm in
				try hkdfExtractKey(salt: salt, ikm: ikm).withUnsafeBytes {
					Data($0)
				}
			}
		}
	}

	func kdfExpand(prk: some ContiguousBytes, info: Data, length: Int) throws -> Data {
		try prk.withUnsafeBytes { prk in
			try hkdfExpandKey(prk: prk, info: info, length: length).withUnsafeBytes {
				Data($0)
			}
		}
	}

	/// The secret-returning KDF seam: the derived bytes go
	/// straight from HKDF's own `SymmetricKey` into a `SecretBytes` with no
	/// `Data` in between, so a value destined for a retained key-schedule
	/// field never round-trips through an unscrubbed buffer. This overrides
	/// the `Data`-wrapping default in `CryptoProvider.swift`.
	func kdfExtractSecret(salt: some ContiguousBytes, ikm: some ContiguousBytes) throws
		-> SecretBytes
	{
		try salt.withUnsafeBytes { salt in
			try ikm.withUnsafeBytes { ikm in
				try SecretBytes(bytes: hkdfExtractKey(salt: salt, ikm: ikm))
			}
		}
	}

	func kdfExpandSecret(prk: some ContiguousBytes, info: Data, length: Int) throws
		-> SecretBytes
	{
		try prk.withUnsafeBytes { prk in
			try SecretBytes(bytes: hkdfExpandKey(prk: prk, info: info, length: length))
		}
	}

	func sign(privateKey: MLS.SignatureSecretKey, content: Data) throws -> Data {
		switch cipherSuite {
		case .curve25519Aes128, .curve25519ChaCha:
			try Curve25519.Signing.PrivateKey(rawRepresentation: privateKey.data)
				.signature(for: content)
		case .p256Aes128:
			try P256.Signing.PrivateKey(rawRepresentation: privateKey.data).signature(
				for: content
			).derRepresentation
		case .p384Aes256:
			try P384.Signing.PrivateKey(rawRepresentation: privateKey.data).signature(
				for: content
			).derRepresentation
		case .p521Aes256:
			try P521.Signing.PrivateKey(rawRepresentation: p521Padded(privateKey.data))
				.signature(
					for: content
				).derRepresentation
		default: throw MLS.CryptoError.unsupportedCipherSuite(cipherSuite)
		}
	}

	/// RFC 8032 §5.1.3 decoding fails when y >= p = 2^255 - 19, or when
	/// x = 0 (y = 1 or y = p - 1) with the sign bit set. Neither
	/// backend rejects these when the key is constructed, and BoringSSL
	/// verifies signatures under them, so check here. A wrong-length key is
	/// rejected; a y with no matching x is left to the backend.
	private static func isCanonicalEd25519Encoding(_ key: Data) -> Bool {
		let bytes = [UInt8](key)
		guard bytes.count == 32 else { return false }
		let signBit = bytes[31] & 0x80 != 0
		let highBytes = bytes[1..<31].allSatisfy { $0 == 0xff } && bytes[31] & 0x7f == 0x7f
		if highBytes && bytes[0] >= 0xed { return false }
		let middleZero = bytes[1..<31].allSatisfy { $0 == 0 } && bytes[31] & 0x7f == 0
		let yIsOne = middleZero && bytes[0] == 0x01
		let yIsPMinusOne = highBytes && bytes[0] == 0xec
		return !(signBit && (yIsOne || yIsPMinusOne))
	}

	private static let smallOrderEd25519Encodings: Set<Data> = Set(
		[
			// The eight canonical encodings, orders 1, 2, 4, 4, 8, 8, 8, 8.
			"0100000000000000000000000000000000000000000000000000000000000000",
			"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
			"0000000000000000000000000000000000000000000000000000000000000000",
			"0000000000000000000000000000000000000000000000000000000000000080",
			"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
			"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
			"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
			"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
			// Non-canonical encodings that a lenient decoder reduces to
			// one of the above: y = 1 with the sign bit, y = p - 1 with
			// the sign bit, y = p and p + 1 with either sign bit.
			"0100000000000000000000000000000000000000000000000000000000000080",
			"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
			"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
			"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		].map { hex in
			Data(
				stride(from: 0, to: hex.count, by: 2).map {
					let start = hex.index(hex.startIndex, offsetBy: $0)
					return UInt8(
						hex[start..<hex.index(start, offsetBy: 2)],
						radix: 16)!
				})
		})

	/// True for the 14 encodings that decode to a point of order 1, 2, 4 or
	/// 8. Policy matching ed25519-dalek's `verify_strict`, which rejects a
	/// small-order public key and a small-order R; RFC 8032 has no such
	/// rule.
	private static func isSmallOrderEd25519Encoding(_ bytes: Data) -> Bool {
		smallOrderEd25519Encodings.contains(bytes)
	}

	func verify(publicKey: MLS.SignaturePublicKey, content: Data, signature: Data) throws
		-> Bool
	{
		switch cipherSuite {
		case .curve25519Aes128, .curve25519ChaCha:
			guard Self.isCanonicalEd25519Encoding(publicKey.data) else {
				throw MLS.CryptoError.invalidPublicKey
			}
			guard !Self.isSmallOrderEd25519Encoding(publicKey.data) else {
				throw MLS.CryptoError.invalidPublicKey
			}
			if signature.count == 64,
				Self.isSmallOrderEd25519Encoding(signature.prefix(32))
			{
				return false
			}
			return try Curve25519.Signing.PublicKey(rawRepresentation: publicKey.data)
				.isValidSignature(signature, for: content)
		case .p256Aes128:
			// MLS encodes an ECDSA public key as an uncompressed point
			// (RFC 9420 §5.1.1 / RFC 8446 §4.2.8.2), 0x04 || X || Y —
			// swift-crypto's `rawRepresentation` omits the 0x04, so decode
			// with `x963Representation`.
			return try P256.Signing.PublicKey(x963Representation: publicKey.data)
				.isValidSignature(
					P256.Signing.ECDSASignature(derRepresentation: signature),
					for: content)
		case .p384Aes256:
			return try P384.Signing.PublicKey(x963Representation: publicKey.data)
				.isValidSignature(
					P384.Signing.ECDSASignature(derRepresentation: signature),
					for: content)
		case .p521Aes256:
			return try P521.Signing.PublicKey(x963Representation: publicKey.data)
				.isValidSignature(
					P521.Signing.ECDSASignature(derRepresentation: signature),
					for: content)
		default: throw MLS.CryptoError.unsupportedCipherSuite(cipherSuite)
		}
	}

	var aeadKeySize: Int {
		switch cipherSuite {
		case .curve25519Aes128, .p256Aes128: 16
		case .curve25519ChaCha, .p384Aes256, .p521Aes256: 32
		default: 0
		}
	}

	var aeadNonceSize: Int { 12 }

	func aeadSeal(key: Data, nonce: Data, aad: Data?, plaintext: Data) throws -> Data {
		do {
			switch cipherSuite {
			case .curve25519Aes128, .p256Aes128, .p384Aes256, .p521Aes256:
				let sealed = try AES.GCM.seal(
					plaintext, using: SymmetricKey(data: key),
					nonce: try AES.GCM.Nonce(data: nonce),
					authenticating: aad ?? Data()
				)
				guard let combined = sealed.combined else {
					throw MLS.CryptoError.aeadSealFailed
				}
				// `combined` is nonce || ciphertext || tag; MLS carries only
				// ciphertext || tag (the nonce is supplied separately), so
				// drop the leading nonce.
				return combined.dropFirst(aeadNonceSize)
			case .curve25519ChaCha:
				let sealed = try ChaChaPoly.seal(
					plaintext, using: SymmetricKey(data: key),
					nonce: try ChaChaPoly.Nonce(data: nonce),
					authenticating: aad ?? Data()
				)
				return sealed.ciphertext + sealed.tag
			default: throw MLS.CryptoError.unsupportedCipherSuite(cipherSuite)
			}
		} catch let error as MLS.CryptoError {
			throw error
		} catch {
			throw MLS.CryptoError.aeadSealFailed
		}
	}

	func aeadOpen(key: Data, nonce: Data, aad: Data?, ciphertext: Data) throws -> Data {
		do {
			switch cipherSuite {
			case .curve25519Aes128, .p256Aes128, .p384Aes256, .p521Aes256:
				let sealedBox = try AES.GCM.SealedBox(
					nonce: try AES.GCM.Nonce(data: nonce),
					ciphertext: ciphertext.dropLast(16),
					tag: ciphertext.suffix(16))
				return try AES.GCM.open(
					sealedBox, using: SymmetricKey(data: key),
					authenticating: aad ?? Data())
			case .curve25519ChaCha:
				let box = try ChaChaPoly.SealedBox(
					nonce: try ChaChaPoly.Nonce(data: nonce),
					ciphertext: ciphertext.dropLast(16),
					tag: ciphertext.suffix(16)
				)
				return try ChaChaPoly.open(
					box, using: SymmetricKey(data: key),
					authenticating: aad ?? Data())
			default: throw MLS.CryptoError.unsupportedCipherSuite(cipherSuite)
			}
		} catch let error as MLS.CryptoError {
			throw error
		} catch {
			throw MLS.CryptoError.aeadOpenFailed
		}
	}

	private var hpkeCiphersuite: HPKE.Ciphersuite {
		switch cipherSuite {
		case .curve25519Aes128:
			HPKE.Ciphersuite(
				kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_128)
		case .curve25519ChaCha:
			HPKE.Ciphersuite(
				kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .chaChaPoly)
		case .p256Aes128:
			HPKE.Ciphersuite(
				kem: .P256_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_128)
		case .p384Aes256:
			HPKE.Ciphersuite(
				kem: .P384_HKDF_SHA384, kdf: .HKDF_SHA384, aead: .AES_GCM_256)
		case .p521Aes256:
			HPKE.Ciphersuite(
				kem: .P521_HKDF_SHA512, kdf: .HKDF_SHA512, aead: .AES_GCM_256)
		default:
			// Unreachable: every caller is guarded by this switch's `throw`.
			HPKE.Ciphersuite(
				kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_128)
		}
	}

	func hpkeGenerateKeyPair() throws -> (MLS.HpkeSecretKey, MLS.HpkePublicKey) {
		switch cipherSuite {
		case .curve25519Aes128, .curve25519ChaCha:
			let sk = Curve25519.KeyAgreement.PrivateKey()
			return (
				try .init(sk.rawRepresentation),
				.init(sk.publicKey.rawRepresentation)
			)
		case .p256Aes128:
			let sk = P256.KeyAgreement.PrivateKey()
			return (
				try .init(sk.rawRepresentation),
				.init(sk.publicKey.x963Representation)
			)
		case .p384Aes256:
			let sk = P384.KeyAgreement.PrivateKey()
			return (
				try .init(sk.rawRepresentation),
				.init(sk.publicKey.x963Representation)
			)
		case .p521Aes256:
			let sk = P521.KeyAgreement.PrivateKey()
			return (
				try .init(sk.rawRepresentation),
				.init(sk.publicKey.x963Representation)
			)
		default: throw MLS.CryptoError.unsupportedCipherSuite(cipherSuite)
		}
	}

	private static let x25519Probe: Curve25519.KeyAgreement.PrivateKey = {
		do {
			return try .init(rawRepresentation: Data(repeating: 0x2a, count: 32))
		} catch {
			preconditionFailure("a 32-byte X25519 scalar is always valid")
		}
	}()

	func validateHpkePublicKey(_ key: MLS.HpkePublicKey) throws {
		do {
			switch cipherSuite {
			case .curve25519Aes128, .curve25519ChaCha:
				// X25519 clamps the scalar to a multiple of 8, so every
				// small-order u, canonical or not, yields the all-zero
				// secret. CryptoKit throws on it; BoringSSL returns it.
				let shared = try Self.x25519Probe.sharedSecretFromKeyAgreement(
					with: Curve25519.KeyAgreement.PublicKey(
						rawRepresentation: key.data))
				let allZero = shared.withUnsafeBytes { $0.allSatisfy { $0 == 0 } }
				if allZero { throw MLS.CryptoError.invalidPublicKey }
			case .p256Aes128:
				_ = try P256.KeyAgreement.PublicKey(x963Representation: key.data)
			case .p384Aes256:
				_ = try P384.KeyAgreement.PublicKey(x963Representation: key.data)
			case .p521Aes256:
				_ = try P521.KeyAgreement.PublicKey(x963Representation: key.data)
			default: throw MLS.CryptoError.unsupportedCipherSuite(cipherSuite)
			}
		} catch let error as MLS.CryptoError {
			throw error
		} catch {
			throw MLS.CryptoError.invalidPublicKey
		}
	}

	func hpkeSeal(publicKey: MLS.HpkePublicKey, info: Data, aad: Data?, plaintext: Data) throws
		-> (enc: Data, ciphertext: Data)
	{
		try validateHpkePublicKey(publicKey)
		let suite = hpkeCiphersuite
		switch cipherSuite {
		case .curve25519Aes128, .curve25519ChaCha:
			var sender = try HPKE.Sender(
				recipientKey: try Curve25519.KeyAgreement.PublicKey(
					rawRepresentation: publicKey.data), ciphersuite: suite,
				info: info
			)
			let ct = try seal(&sender, aad: aad, plaintext: plaintext)
			return (sender.encapsulatedKey, ct)
		case .p256Aes128:
			var sender = try HPKE.Sender(
				recipientKey: try P256.KeyAgreement.PublicKey(
					x963Representation: publicKey.data), ciphersuite: suite,
				info: info
			)
			let ct = try seal(&sender, aad: aad, plaintext: plaintext)
			return (sender.encapsulatedKey, ct)
		case .p384Aes256:
			var sender = try HPKE.Sender(
				recipientKey: try P384.KeyAgreement.PublicKey(
					x963Representation: publicKey.data), ciphersuite: suite,
				info: info
			)
			let ct = try seal(&sender, aad: aad, plaintext: plaintext)
			return (sender.encapsulatedKey, ct)
		case .p521Aes256:
			var sender = try HPKE.Sender(
				recipientKey: try P521.KeyAgreement.PublicKey(
					x963Representation: publicKey.data), ciphersuite: suite,
				info: info
			)
			let ct = try seal(&sender, aad: aad, plaintext: plaintext)
			return (sender.encapsulatedKey, ct)
		default: throw MLS.CryptoError.unsupportedCipherSuite(cipherSuite)
		}
	}

	func hpkeOpen(
		enc: Data, secretKey: MLS.HpkeSecretKey, info: Data, aad: Data?, ciphertext: Data
	) throws -> Data {
		let suite = hpkeCiphersuite
		switch cipherSuite {
		case .curve25519Aes128, .curve25519ChaCha:
			var recipient = try HPKE.Recipient(
				privateKey: try Curve25519.KeyAgreement.PrivateKey(
					rawRepresentation: secretKey.data),
				ciphersuite: suite, info: info, encapsulatedKey: enc
			)
			return try open(&recipient, aad: aad, ciphertext: ciphertext)
		case .p256Aes128:
			var recipient = try HPKE.Recipient(
				privateKey: try P256.KeyAgreement.PrivateKey(
					rawRepresentation: secretKey.data),
				ciphersuite: suite, info: info, encapsulatedKey: enc
			)
			return try open(&recipient, aad: aad, ciphertext: ciphertext)
		case .p384Aes256:
			var recipient = try HPKE.Recipient(
				privateKey: try P384.KeyAgreement.PrivateKey(
					rawRepresentation: secretKey.data),
				ciphersuite: suite, info: info, encapsulatedKey: enc
			)
			return try open(&recipient, aad: aad, ciphertext: ciphertext)
		case .p521Aes256:
			var recipient = try HPKE.Recipient(
				privateKey: try P521.KeyAgreement.PrivateKey(
					rawRepresentation: p521Padded(secretKey.data)),
				ciphersuite: suite, info: info, encapsulatedKey: enc
			)
			return try open(&recipient, aad: aad, ciphertext: ciphertext)
		default: throw MLS.CryptoError.unsupportedCipherSuite(cipherSuite)
		}
	}

	private func seal(_ sender: inout HPKE.Sender, aad: Data?, plaintext: Data) throws -> Data {
		if let aad {
			try sender.seal(plaintext, authenticating: aad)
		} else {
			try sender.seal(plaintext)
		}
	}

	private func open(_ recipient: inout HPKE.Recipient, aad: Data?, ciphertext: Data) throws
		-> Data
	{
		if let aad {
			try recipient.open(ciphertext, authenticating: aad)
		} else {
			try recipient.open(ciphertext)
		}
	}

	// MARK: - DeriveKeyPair (RFC 9180 §7.1.3)
	//
	// The one HPKE operation this provider implements directly rather than
	// delegates — swift-crypto's DH key types expose no deterministic-keygen
	// entry point at all (confirmed by reading HPKEDiffieHellmanPrivateKeyGeneration:
	// only `generate()`, no seed-based initializer). Built directly over this
	// same type's own `kdfExtract`/`kdfExpand` (RFC 5869 Extract/Expand),
	// which the delegated HPKE path never needed exposed at this level but
	// this one does.

	private var hpkeKemID: UInt16 {
		switch cipherSuite {
		case .curve25519Aes128, .curve25519ChaCha: 0x0020  // DHKEM(X25519, HKDF-SHA256)
		case .p256Aes128: 0x0010  // DHKEM(P-256, HKDF-SHA256)
		case .p384Aes256: 0x0011  // DHKEM(P-384, HKDF-SHA384)
		case .p521Aes256: 0x0012  // DHKEM(P-521, HKDF-SHA512)
		default: 0
		}
	}

	/// `Nsk` for the supported suites (RFC 9180 §7.1); `nil` where the suite is
	/// not backed (snapshot restore then falls back to the non-empty check only).
	public var hpkeSecretKeySize: Int? {
		switch cipherSuite {
		case .curve25519Aes128, .curve25519ChaCha, .p256Aes128: 32
		case .p384Aes256: 48
		case .p521Aes256: 66
		default: nil
		}
	}

	/// `0xFF` for P-256/P-384, `0x01` for P-521 (RFC 9180 Table 2's
	/// bitmask column — applied to the first byte of a DeriveKeyPair
	/// candidate before validating it), `nil` where no rejection sampling
	/// is needed (X25519: any clamped 32 bytes is a valid scalar).
	private var hpkeRejectionSamplingBitmask: UInt8? {
		switch cipherSuite {
		case .curve25519Aes128, .curve25519ChaCha: nil
		case .p256Aes128, .p384Aes256: 0xFF
		case .p521Aes256: 0x01
		default: nil
		}
	}

	/// RFC 9180 §4 `LabeledExtract`/`LabeledExpand` scoped to this suite's KEM
	/// `suite_id`, for DeriveKeyPair. Thin wrappers over the public
	/// `hpkeLabeledExtract`/`hpkeLabeledExpand` provider-authoring toolkit
	/// (`HPKEProviderToolkit.swift`) — the same primitives a custom-KEM provider
	/// reuses. swift-crypto's own HPKE type composes the combined HPKE `suite_id`
	/// internally for `hpkeSeal`/`hpkeOpen`, so only the KEM scope is needed here.
	private func kemLabeledExtract(salt: Data, label: String, ikm: Data) throws -> Data {
		try hpkeLabeledExtract(
			suiteID: MLS.hpkeKEMSuiteID(kemID: hpkeKemID), salt: salt, label: label,
			ikm: ikm)
	}

	private func kemLabeledExpand(prk: Data, label: String, info: Data, length: Int) throws
		-> Data
	{
		try hpkeLabeledExpand(
			suiteID: MLS.hpkeKEMSuiteID(kemID: hpkeKemID), prk: prk, label: label,
			info: info,
			length: length)
	}

	/// The public key for a raw private-key byte string, backing
	/// `hpkeDeriveKeyPair` — where it also doubles, for the NIST curves, as
	/// the rejection-sampling candidate's validity check: an out-of-range
	/// scalar throws here rather than silently producing a point that isn't
	/// actually on the curve.
	private func hpkePublicKey(for secretKey: MLS.HpkeSecretKey) throws -> MLS.HpkePublicKey {
		switch cipherSuite {
		case .curve25519Aes128, .curve25519ChaCha:
			.init(
				try Curve25519.KeyAgreement.PrivateKey(
					rawRepresentation: secretKey.data
				).publicKey.rawRepresentation)
		case .p256Aes128:
			.init(
				try P256.KeyAgreement.PrivateKey(rawRepresentation: secretKey.data)
					.publicKey.x963Representation)
		case .p384Aes256:
			.init(
				try P384.KeyAgreement.PrivateKey(rawRepresentation: secretKey.data)
					.publicKey.x963Representation)
		case .p521Aes256:
			.init(
				try P521.KeyAgreement.PrivateKey(
					rawRepresentation: p521Padded(secretKey.data)
				)
				.publicKey.x963Representation)
		default: throw MLS.CryptoError.unsupportedCipherSuite(cipherSuite)
		}
	}

	func hpkeDeriveKeyPair(ikm: some ContiguousBytes) throws -> (
		MLS.HpkeSecretKey, MLS.HpkePublicKey
	) {
		guard let nsk = hpkeSecretKeySize else {
			throw MLS.CryptoError.unsupportedCipherSuite(cipherSuite)
		}
		// RFC 9180 §4's LabeledExtract concatenates `ikm` into a byte string
		// that is then hashed, so the seed's bytes must be materialized here
		// regardless of custody — an inherent `Data` for the hash input, not a
		// stray copy. The seed (an `external_secret`) is used once per epoch.
		let ikm = ikm.withUnsafeBytes { Data($0) }
		let dkpPrk = try kemLabeledExtract(salt: Data(), label: "dkp_prk", ikm: ikm)

		guard let bitmask = hpkeRejectionSamplingBitmask else {
			// X25519: no candidate loop: any clamped 32 bytes is valid.
			let sk = try MLS.HpkeSecretKey(
				kemLabeledExpand(
					prk: dkpPrk, label: "sk", info: Data(),
					length: nsk))
			return (sk, try hpkePublicKey(for: sk))
		}

		// NIST curves: RFC 9180 gives 255 attempts to land inside the
		// curve's order; each candidate's leading byte is masked down to
		// the curve's real bit width before validating it as a scalar. The
		// masking mutates the derived bytes in place, so this path keeps
		// the `Data`-returning `kemLabeledExpand`; the result is wrapped
		// into zeroizing storage once the masking is done.
		for counter in UInt8(0)...254 {
			var candidate = try kemLabeledExpand(
				prk: dkpPrk, label: "candidate", info: Data([counter]),
				length: nsk)
			candidate[0] &= bitmask
			let candidateKey = try MLS.HpkeSecretKey(candidate)
			if let publicKey = try? hpkePublicKey(for: candidateKey) {
				return (candidateKey, publicKey)
			}
		}
		throw MLS.CryptoError.invalidKey
	}

	/// P-521's scalar is 66 bytes (⌈521/8⌉), but the top byte holds only
	/// one significant bit, so roughly half of all P-521 private keys have
	/// a leading zero byte in that representation — and some encoders
	/// (confirmed: the official `message-protection.json` RFC 9420 test
	/// vector) strip it as a minimal-length integer, producing 65 bytes.
	/// swift-crypto's `P521....PrivateKey(rawRepresentation:)` requires
	/// exactly 66 and throws otherwise. Left-padding restores the value
	/// without changing it — zero-extending a big-endian integer is a
	/// no-op on its magnitude.
	///
	/// This is a deliberate plaintext exit for a P-521 private key: the
	/// padded value is a `Data`, and there is no portable way to prepend
	/// bytes into zeroizing storage at this project's floor. It is the one
	/// place a private key's `SecretBytes` is copied out — swift
	/// -crypto's fixed-width requirement forces it, and the result is
	/// consumed immediately by the `PrivateKey` init it feeds. `some
	/// ContiguousBytes` so both an `HpkeSecretKey`'s and a
	/// `SignatureSecretKey`'s `SecretBytes` pass through the one helper.
	private func p521Padded(_ raw: some ContiguousBytes) -> Data {
		let raw = raw.withUnsafeBytes { Data($0) }
		return raw.count >= 66 ? raw : Data(repeating: 0, count: 66 - raw.count) + raw
	}
}
