import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import SecretBytes

/// Members with real keys and one-package KeyPackage batches, and groups
/// created from them.
extension Fixture {
	static func slimCapabilities(_ suite: MLS.CipherSuite) -> MLS.Capabilities {
		capabilities(
			suite,
			extensions: [appDataDictionaryType, MLS.Slim.Draft01.ExtensionType.slimMLS])
	}

	struct Member {
		let signer: Signer
		let leafSecretKey: MLS.HpkeSecretKey
		let keyPackage: MLS.Slim.KeyPackage
		/// Everything `keyPackage` references.
		let carrier: MLS.Slim.LargeObjectCarrier
		let initSecretKey: MLS.HpkeSecretKey

		var provider: any MLS.CipherSuiteProvider { signer.provider }
		var sign: MLS.SigningClosure { signer.signingClosure }

		func create(
			groupID: Data = Data("group".utf8), extensions: [MLS.Extension] = [],
			epochSecret: SecretBytes? = nil
		) throws -> MLS.Slim.Group {
			try MLS.Slim.Group.create(
				provider, groupID: groupID, keyPackage: keyPackage,
				carrier: carrier,
				leafSecretKey: leafSecretKey, extensions: extensions,
				epochSecret: epochSecret
					?? SecretBytes(randomByteCount: provider.hashSize),
				lifetimeCheck: .unchecked)
		}
	}

	static func member(
		_ suite: MLS.CipherSuite = .init(id: 0x0001), identity: String = "alice",
		capabilities: MLS.Capabilities? = nil
	) throws -> Member {
		let signer = try Signer(suite, identity: identity)
		let provider = signer.provider
		let (leafSecretKey, leafKey) = try provider.hpkeGenerateKeyPair()
		let (initSecretKey, initKey) = try provider.hpkeGenerateKeyPair()
		let batch = try MLS.Slim.KeyPackage.makeBatch(
			[
				MLS.Slim.KeyPackage.BatchEntry(
					initKey: initKey, encryptionKey: leafKey,
					lifetime: MLS.Lifetime(notBefore: 0, notAfter: .max),
					capabilities: capabilities ?? slimCapabilities(suite))
			], signatureKey: signer.publicKey, credential: signer.credential,
			sign: signer.signingClosure, using: provider)
		return Member(
			signer: signer, leafSecretKey: leafSecretKey,
			keyPackage: batch.keyPackages[0], carrier: batch.carrier,
			initSecretKey: initSecretKey)
	}
}
