import MLSCodec
import MLSCrypto
import MLSVocabulary

extension MLS.Slim {
	/// -01 §6.1:
	/// ```
	/// struct {
	///   HPKEPublicKey      hpke_public_keys<V>;
	///   SignaturePublicKey signature_public_keys<V>;
	///   Credential         credentials<V>;
	///   HPKECiphertext     hpke_ciphertexts<V>;
	///   Signature          signatures<V>;
	/// } LargeObjectCarrier;
	/// ```
	/// "The carrier is NOT part of the signed structure. The DS MAY add,
	/// remove, reorder, or substitute entries" — so the codec imposes no
	/// order or uniqueness, and nothing here is trusted: entries become
	/// usable only through ``LargeObjectResolver``.
	public struct LargeObjectCarrier: Equatable, Sendable {
		public var hpkePublicKeys: [MLS.HpkePublicKey]
		public var signaturePublicKeys: [MLS.SignaturePublicKey]
		public var credentials: [MLS.Credential]
		public var hpkeCiphertexts: [MLS.HpkeCiphertext]
		public var signatures: [Signature]

		public init(
			hpkePublicKeys: [MLS.HpkePublicKey] = [],
			signaturePublicKeys: [MLS.SignaturePublicKey] = [],
			credentials: [MLS.Credential] = [],
			hpkeCiphertexts: [MLS.HpkeCiphertext] = [],
			signatures: [Signature] = []
		) {
			self.hpkePublicKeys = hpkePublicKeys
			self.signaturePublicKeys = signaturePublicKeys
			self.credentials = credentials
			self.hpkeCiphertexts = hpkeCiphertexts
			self.signatures = signatures
		}
	}
}

extension MLS.Slim.LargeObjectCarrier: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encodeVector(hpkePublicKeys)
		try writer.encodeVector(signaturePublicKeys)
		try writer.encodeVector(credentials)
		try writer.encodeVector(hpkeCiphertexts)
		try writer.encodeVector(signatures)
	}

	public init(from reader: inout MLS.Reader) throws {
		self.init(
			hpkePublicKeys: try reader.decodeVector(),
			signaturePublicKeys: try reader.decodeVector(),
			credentials: try reader.decodeVector(),
			hpkeCiphertexts: try reader.decodeVector(),
			signatures: try reader.decodeVector())
	}
}

extension MLS.Slim.LargeObjectCarrier {
	mutating func merge(_ other: Self) {
		hpkePublicKeys += other.hpkePublicKeys
		signaturePublicKeys += other.signaturePublicKeys
		credentials += other.credentials
		hpkeCiphertexts += other.hpkeCiphertexts
		signatures += other.signatures
	}
}
