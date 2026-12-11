import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSVocabulary

extension MLS.Slim.KeyPackage {
	/// One KeyPackage's own fields in a batch (-01 §7.3 steps 1-2).
	public struct BatchEntry: Sendable {
		/// The init key a Welcome to this KeyPackage is encrypted to.
		public var initKey: MLS.HpkePublicKey
		/// The leaf's HPKE encryption key; must differ from `initKey`.
		public var encryptionKey: MLS.HpkePublicKey
		/// The leaf's lifetime.
		public var lifetime: MLS.Lifetime
		/// The leaf's capabilities.
		public var capabilities: MLS.Capabilities
		/// The leaf's extensions. Batch creation adds the
		/// ``MLS/Slim/OuterKeyPackageHash`` component to an
		/// `app_data_dictionary` here, creating it if absent.
		public var leafExtensions: [MLS.Extension]
		/// The outer KeyPackage's extensions.
		public var outerExtensions: [MLS.Extension]

		/// Creates an entry with these keys and leaf fields.
		public init(
			initKey: MLS.HpkePublicKey, encryptionKey: MLS.HpkePublicKey,
			lifetime: MLS.Lifetime, capabilities: MLS.Capabilities,
			leafExtensions: [MLS.Extension] = [], outerExtensions: [MLS.Extension] = []
		) {
			self.initKey = initKey
			self.encryptionKey = encryptionKey
			self.lifetime = lifetime
			self.capabilities = capabilities
			self.leafExtensions = leafExtensions
			self.outerExtensions = outerExtensions
		}
	}

	/// Returns one KeyPackage per entry, in order, all authenticated by one
	/// batch signature from `sign` over the batch's Merkle root, under
	/// `provider`'s cipher suite and MLS 1.0, and a carrier holding the
	/// objects they reference (-01 §7.3 steps 1-6). Throws
	/// `MLS.GroupError.keyPackageInitKeyReused` for an entry whose init key
	/// is its leaf key.
	///
	/// Each leaf's capabilities gain `app_data_dictionary`, which RFC 9420
	/// §7.2 requires of a leaf carrying it. The carrier holds every object
	/// the packages reference: init and leaf HPKE keys, the signature key,
	/// the credential and the batch signature. `sign` is called once,
	/// with role `.leafNode`, since the batch signature stands in for each
	/// leaf's own. `sign` must sign with the private key for `signatureKey`,
	/// which `credential` must bind; neither is checked here.
	public static func makeBatch(
		_ entries: [BatchEntry], signatureKey: MLS.SignaturePublicKey,
		credential: MLS.Credential, sign: MLS.SigningClosure,
		using provider: any MLS.CipherSuiteProvider
	) throws -> (keyPackages: [MLS.Slim.KeyPackage], carrier: MLS.Slim.LargeObjectCarrier) {
		guard !entries.isEmpty else { throw MLS.Slim.KeyPackageMerkleError.emptyBatch }
		let version = MLS.ProtocolVersion.mls10
		let cipherSuite = provider.cipherSuite
		let signatureKeyRef = try MLS.Slim.SignaturePublicKeyRef.compute(
			for: signatureKey, using: provider)
		let credentialRef = try MLS.Slim.CredentialRef.compute(
			for: credential, using: provider)

		var outers: [MLS.Slim.OuterKeyPackage] = []
		var leafTBS: [MLS.Slim.LeafNodeTBS] = []
		for entry in entries {
			guard entry.initKey != entry.encryptionKey else {
				throw MLS.GroupError.keyPackageInitKeyReused
			}
			let outer = MLS.Slim.OuterKeyPackage(
				version: version, cipherSuite: cipherSuite,
				initKeyRef: try .compute(for: entry.initKey, using: provider),
				extensions: entry.outerExtensions)
			var capabilities = entry.capabilities
			if !capabilities.extensions.contains(appDataDictionaryType) {
				capabilities.extensions.append(appDataDictionaryType)
			}
			outers.append(outer)
			leafTBS.append(
				try MLS.Slim.LeafNodeTBS(
					encryptionKeyRef: .compute(
						for: entry.encryptionKey, using: provider),
					signatureKeyRef: signatureKeyRef,
					credentialRef: credentialRef,
					capabilities: capabilities,
					source: .keyPackage(entry.lifetime),
					extensions: try entry.leafExtensions.settingComponent(
						MLS.Slim.Draft01.ComponentID.outerKeyPackageHash,
						to: MLS.Slim.OuterKeyPackageHash.compute(
							for: outer, using: provider
						)
						.mlsEncoded()),
					placement: .keyPackage))
		}

		let leafHashes = try leafTBS.map { try $0.merkleLeafHash(using: provider) }
		let batchTBS = MLS.Slim.KeyPackageBatchTBS(
			version: version, cipherSuite: cipherSuite,
			signatureKeyRef: signatureKeyRef,
			treeSize: UInt32(entries.count),
			merkleRoot: try MLS.Slim.KeyPackageMerkle.root(
				over: leafHashes, using: provider))
		let signature = MLS.Slim.Signature(
			try MLS.sign(
				sign, role: .leafNode,
				label: MLS.Slim.Draft01.SignatureLabel.keyPackageBatch,
				content: try batchTBS.mlsEncoded()))
		let signatureRef = try MLS.Slim.SignatureRef.compute(
			for: signature, using: provider)

		var keyPackages: [MLS.Slim.KeyPackage] = []
		for (index, tbs) in leafTBS.enumerated() {
			let proof = try MLS.Slim.KeyPackageMerkle.proof(
				forLeafAt: UInt32(index), in: leafHashes, using: provider)
			keyPackages.append(
				MLS.Slim.KeyPackage(
					outerKeyPackage: outers[index],
					leafNode: try MLS.Slim.LeafNode(
						tbs: tbs, signatureRef: signatureRef, proof: proof))
			)
		}
		let carrier = MLS.Slim.LargeObjectCarrier(
			hpkePublicKeys: entries.flatMap { [$0.initKey, $0.encryptionKey] },
			signaturePublicKeys: [signatureKey], credentials: [credential],
			signatures: [signature])
		return (keyPackages, carrier)
	}
}

extension [MLS.Extension] {
	/// These extensions with `value` as the component `id` of the first
	/// `app_data_dictionary`, which is appended when there is none; a
	/// component already under that id is replaced. A nil `value` removes the
	/// component and never adds a dictionary.
	func settingComponent(
		_ id: MLS.Extensions.ComponentID, to value: Data?
	) throws -> [MLS.Extension] {
		var extensions = self
		var dictionary = MLS.Extensions.AppDataDictionary()
		let existing = extensions.firstIndex { $0.type == appDataDictionaryType }
		if let existing {
			dictionary = try MLS.Extensions.AppDataDictionary(
				mlsEncoded: extensions[existing].data)
		} else if value == nil {
			return extensions
		}
		dictionary.components[id] = value
		let merged = MLS.Extension(
			type: appDataDictionaryType, data: try dictionary.mlsEncoded())
		if let existing { extensions[existing] = merged } else { extensions.append(merged) }
		return extensions
	}
}
