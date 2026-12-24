import Foundation
import MLSCodec
import SecretBytes

extension MLS {
	public enum CryptoError: Error, Sendable {
		case unsupportedCipherSuite(CipherSuite)
		case signatureVerificationFailed
		case aeadSealFailed
		case aeadOpenFailed
		case invalidKey
		case invalidPublicKey
	}

	/// The raw cryptographic primitives for exactly one cipher suite —
	/// hash, HKDF-style Extract/Expand, AEAD, signature, and the
	/// Diffie-Hellman operations HPKE's DHKEM needs. Everything MLS-specific
	/// (ExpandWithLabel, DeriveSecret, HPKE's KeySchedule, EncryptWithLabel)
	/// is built once, generically, on top of this — never reimplemented per
	/// provider.
	///
	/// This is the seam. `SwiftCryptoProvider` is one conformer, backing the
	/// five classical suites buildable on swift-crypto alone (no suite needs
	/// an elliptic curve swift-crypto lacks); it also hands out an internal
	/// conformer for the provisional PQ suite 0x0021, whose HPKE is assembled
	/// from `hpkeBaseModeKeySchedule` over ML-KEM-768. A suite it cannot
	/// back — 4, 6, another PQ suite, anything else — is exactly what
	/// another conformer is for; nothing above this protocol needs to change
	/// to add one.
	public protocol CipherSuiteProvider: Sendable {
		var cipherSuite: CipherSuite { get }

		/// `Nh` — the hash/KDF's native digest size in bytes.
		var hashSize: Int { get }

		/// Fresh random bytes. A protocol requirement (with a CSPRNG
		/// default below) rather than an extension-only method, so a
		/// conforming test provider can substitute deterministic bytes
		/// through `any CipherSuiteProvider` — statically-dispatched
		/// extension defaults cannot be overridden that way, which would
		/// make anything generating randomness internally untestable
		/// byte-for-byte.
		func randomBytes(_ count: Int) -> Data
		func hash(_ data: Data) throws -> Data

		/// RFC 5869 `Extract(salt, ikm) -> PRK`. `ikm` is `some ContiguousBytes`
		/// so a zeroizing secret (a resumption PSK in the §8.4 fold) can be the
		/// input key material without a `Data` copy first.
		func kdfExtract(salt: some ContiguousBytes, ikm: some ContiguousBytes) throws
			-> Data
		/// RFC 5869 `Expand(prk, info, L) -> OKM`.
		func kdfExpand(prk: some ContiguousBytes, info: Data, length: Int) throws -> Data

		/// The secret-returning half of the KDF seam: identical to
		/// `kdfExtract`/`kdfExpand` but the output stays in zeroizing storage
		/// instead of being copied into a `Data` a caller must remember to hold
		/// carefully. This is the path every derivation destined for a retained
		/// key-schedule field uses, so the secret born inside
		/// HKDF never touches an unscrubbed buffer between derivation and
		/// storage. The `Data`-returning forms above stay for the outputs that
		/// genuinely become `Data` — wire tags via `mac`, AEAD keys consumed
		/// in-flight, the DeriveKeyPair candidate a rejection-sampling loop must
		/// mask byte-wise.
		///
		/// Default implementations wrap the `Data` forms (one transient copy),
		/// so a third-party conformer need not implement these; the shipped
		/// `SwiftCryptoProvider` overrides both to construct the `SecretBytes`
		/// straight from HKDF's own `SymmetricKey`, with no `Data` in between.
		func kdfExtractSecret(salt: some ContiguousBytes, ikm: some ContiguousBytes) throws
			-> SecretBytes
		func kdfExpandSecret(prk: some ContiguousBytes, info: Data, length: Int) throws
			-> SecretBytes

		func sign(privateKey: SignatureSecretKey, content: Data) throws -> Data
		func verify(publicKey: SignaturePublicKey, content: Data, signature: Data) throws
			-> Bool

		var aeadKeySize: Int { get }
		var aeadNonceSize: Int { get }
		func aeadSeal(key: Data, nonce: Data, aad: Data?, plaintext: Data) throws -> Data
		func aeadOpen(key: Data, nonce: Data, aad: Data?, ciphertext: Data) throws -> Data

		/// RFC 9180 base-mode HPKE, single-shot — exactly what RFC 9420's
		/// EncryptWithLabel/DecryptWithLabel need and all they need. A
		/// provider owns its own KEM entirely: how `hpkeSeal` gets from a
		/// public key to `(enc, ciphertext)` is its business, not this
		/// protocol's. For the five classical suites `SwiftCryptoProvider`
		/// answers these three by delegating straight to swift-crypto's own
		/// `HPKE.Sender` / `HPKE.Recipient`, which already cover all four KEMs
		/// they need natively. A suite whose KEM swift-crypto's HPKE doesn't
		/// know about — ML-KEM, as in suite 0x0021 — needs a different
		/// conformer, and that conformer answers these the same three
		/// questions using whatever KEM it has; nothing above this
		/// protocol has to know the difference.
		func hpkeGenerateKeyPair() throws -> (HpkeSecretKey, HpkePublicKey)
		func hpkeSeal(publicKey: HpkePublicKey, info: Data, aad: Data?, plaintext: Data)
			throws -> (enc: Data, ciphertext: Data)
		func hpkeOpen(
			enc: Data, secretKey: HpkeSecretKey, info: Data, aad: Data?,
			ciphertext: Data
		) throws -> Data

		/// RFC 9180 §7.1.3 `DeriveKeyPair(ikm)` — deterministic HPKE keygen
		/// from seed bytes. Most HPKE keys in MLS (KeyPackage/LeafNode) are
		/// randomly generated, but the key schedule's `external_secret →
		/// external_pub` step (RFC 9420 §8) is exactly this operation —
		/// `kem_derive` in mls-rs's own naming — so it belongs in the seam.
		/// `ikm` is `some ContiguousBytes` so the (now zeroizing) external
		/// secret feeds it without a `Data` copy.
		func hpkeDeriveKeyPair(ikm: some ContiguousBytes) throws -> (
			HpkeSecretKey, HpkePublicKey
		)

		/// Expected byte length of an HPKE secret (KEM private) key as this
		/// suite stores it (RFC 9180 §7.1 `Nsk` for the classical suites; 96
		/// for 0x0021, which appends a hash to the 64-byte ML-KEM seed;
		/// spec/snapshot.md §3.1). A requirement
		/// (with a `nil` default below, the `randomBytes` pattern) rather than
		/// an extension-only member: snapshot restore reads it through
		/// `any CipherSuiteProvider`, and extension defaults are statically
		/// dispatched — an override or a wrapper's forwarding would be
		/// invisible there. `nil` = the suite has no fixed-width HPKE private
		/// key (nothing to check against); only fixed-size suites are
		/// length-checked at restore.
		var hpkeSecretKeySize: Int? { get }

		/// Throws `CryptoError.invalidPublicKey` for a key this suite's KEM
		/// cannot seal to safely. For callers to check a key where it enters
		/// group state, so a malformed key fails on arrival instead of in
		/// some later committer's `hpkeSeal`. This is this library's policy,
		/// not an RFC 9420 rule: §5.1.1 treats HPKE public keys as opaque,
		/// and RFC 9180 §7.1.4 puts validation on the sender at seal time.
		///
		/// A requirement with a default below (the `hpkeSecretKeySize`
		/// pattern), so a wrapper's override is visible through
		/// `any CipherSuiteProvider`. The default probe-seals, so a
		/// conformer that doesn't implement this still rejects every key
		/// its own `hpkeSeal` would, and reports any seal failure (an
		/// unsupported suite included) as an invalid key. A conformer whose
		/// `hpkeSeal` calls this must implement it, or the two recurse.
		func validateHpkePublicKey(_ key: HpkePublicKey) throws
	}

	/// Looks up the `CipherSuiteProvider` for a suite id. An app composes
	/// its providers here — e.g. `SwiftCryptoProvider` for the classical
	/// suites, a second conformer for anything it adds.
	public protocol CryptoProvider: Sendable {
		var supportedCipherSuites: [CipherSuite] { get }
		func cipherSuiteProvider(for suite: CipherSuite) -> (any CipherSuiteProvider)?
	}
}

extension MLS.CipherSuiteProvider {
	/// RFC 9420's `MAC(key, data)` — HMAC under the suite's hash. Not a
	/// protocol requirement: HKDF-Extract *is* HMAC with the salt as key
	/// (RFC 5869 §2.2), so every conformer already computes this via
	/// `kdfExtract(salt: key, ikm: data)` whether it knows it or not.
	/// Verified against `transcript-hashes.json`'s confirmation tags and
	/// `message-protection.json`'s membership tags — both match this
	/// exactly. Promote to a requirement, with this as the default body, if
	/// a conformer ever needs a MAC that genuinely differs from its own
	/// KDF's Extract — nothing here would need to move.
	public func mac(key: some ContiguousBytes, data: Data) throws -> Data {
		try kdfExtract(salt: key, ikm: data)
	}

	/// Default secret-returning KDF forms: wrap the `Data`-returning
	/// requirements. This keeps a conformer minimal — it need only implement
	/// the two `Data` forms — at the cost of one transient `Data` copy per
	/// call. `SwiftCryptoProvider` overrides both with a hop-free path, so the
	/// shipped provider never mints that transient; the default exists only so
	/// a second conformer compiles without reimplementing the seam.
	public func kdfExtractSecret(salt: some ContiguousBytes, ikm: some ContiguousBytes) throws
		-> SecretBytes
	{
		try SecretBytes(bytes: kdfExtract(salt: salt, ikm: ikm))
	}

	public func kdfExpandSecret(prk: some ContiguousBytes, info: Data, length: Int) throws
		-> SecretBytes
	{
		try SecretBytes(bytes: kdfExpand(prk: prk, info: info, length: length))
	}
}

extension MLS.CipherSuiteProvider {
	/// Fresh random bytes from the platform CSPRNG. A provider-surface
	/// convenience (default implementation, overridable) so construction
	/// code has one randomness seam — the same reasoning that keeps
	/// `beginCommitPath` deterministic by taking its seed as a parameter:
	/// callers own randomness, and tests substitute fixed bytes at the
	/// call sites, not by faking this.
	public func randomBytes(_ count: Int) -> Data {
		var generator = SystemRandomNumberGenerator()
		var bytes = Data(capacity: count)
		for _ in 0..<count {
			bytes.append(UInt8.random(in: .min ... .max, using: &generator))
		}
		return bytes
	}
}

extension MLS.CipherSuiteProvider {
	/// Default `nil`: a suite reports a fixed HPKE private-key length only if it
	/// has one; a suite with no fixed width leaves this `nil` and keeps the
	/// non-empty check only (spec/snapshot.md §3.1).
	public var hpkeSecretKeySize: Int? { nil }

	public func validateHpkePublicKey(_ key: MLS.HpkePublicKey) throws {
		do {
			_ = try hpkeSeal(publicKey: key, info: Data(), aad: nil, plaintext: Data())
		} catch {
			throw MLS.CryptoError.invalidPublicKey
		}
	}
}
