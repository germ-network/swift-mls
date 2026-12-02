import MLSCodec
import MLSCrypto
import SecretBytes

extension MLS {
	/// The random inputs one commit consumes. A parameter struct rather
	/// than internal generation, following `beginCommitPath`'s precedent:
	/// the caller owns randomness, so construction is deterministic and
	/// testable byte-for-byte; `generate` is the production convenience.
	public struct CommitRandomness: Sendable {
		public var firstPathSecret: SecretBytes
		public var leafEncryptionSecretKey: MLS.HpkeSecretKey
		public var leafEncryptionPublicKey: MLS.HpkePublicKey

		public init(
			firstPathSecret: SecretBytes, leafEncryptionSecretKey: MLS.HpkeSecretKey,
			leafEncryptionPublicKey: MLS.HpkePublicKey
		) {
			self.firstPathSecret = firstPathSecret
			self.leafEncryptionSecretKey = leafEncryptionSecretKey
			self.leafEncryptionPublicKey = leafEncryptionPublicKey
		}

		public static func generate(_ provider: any MLS.CipherSuiteProvider) throws
			-> CommitRandomness
		{
			let (secretKey, publicKey) = try provider.hpkeGenerateKeyPair()
			return CommitRandomness(
				firstPathSecret: SecretBytes(randomByteCount: provider.hashSize),
				leafEncryptionSecretKey: secretKey,
				leafEncryptionPublicKey: publicKey)
		}
	}
}
