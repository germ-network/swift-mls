import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSVocabulary

extension MLS.Slim.KeyPackage {
	/// One KeyPackage's own fields in a batch (-01 §7.3 steps 1-2).
	public struct BatchEntry: Sendable {
		public var initKey: MLS.HpkePublicKey
		public var encryptionKey: MLS.HpkePublicKey
		public var lifetime: MLS.Lifetime
		public var capabilities: MLS.Capabilities
		/// The leaf's extensions. Batch creation adds the
		/// ``MLS/Slim/OuterKeyPackageHash`` component to an
		/// `app_data_dictionary` here, creating it if absent.
		public var leafExtensions: [MLS.Extension]
		/// The outer KeyPackage's extensions.
		public var extensions: [MLS.Extension]

		public init(
			initKey: MLS.HpkePublicKey, encryptionKey: MLS.HpkePublicKey,
			lifetime: MLS.Lifetime, capabilities: MLS.Capabilities,
			leafExtensions: [MLS.Extension] = [], extensions: [MLS.Extension] = []
		) {
			self.initKey = initKey
			self.encryptionKey = encryptionKey
			self.lifetime = lifetime
			self.capabilities = capabilities
			self.leafExtensions = leafExtensions
			self.extensions = extensions
		}
	}

	/// -01 §7.3 steps 1-6: one KeyPackage per entry, in order, all
	/// authenticated by one batch signature from `sign` over the batch's
	/// Merkle root, under `provider`'s cipher suite and MLS 1.0.
	///
	/// Each leaf's capabilities gain `app_data_dictionary`, which RFC 9420
	/// §7.2 requires of a leaf carrying it. The carrier holds every object
	/// the packages reference: init and leaf HPKE keys, the signature key,
	/// the credential and the batch signature. `sign` is called once,
	/// with role `.leafNode`, since the batch signature stands in for each
	/// leaf's own.
	public static func makeBatch(
		_ entries: [BatchEntry], signatureKey: MLS.SignaturePublicKey,
		credential: MLS.Credential, sign: MLS.SigningClosure,
		using provider: any MLS.CipherSuiteProvider
	) throws -> (keyPackages: [MLS.Slim.KeyPackage], carrier: MLS.Slim.LargeObjectCarrier) {
		fatalError("unimplemented")
	}
}
