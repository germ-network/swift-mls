import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSGroupEngine
import MLSProfileSlim
import MLSVocabulary
import Testing

/// SlimKeyPackage batch creation (-01 §7.3 steps 1-6).
@Suite struct KeyPackageBatchTests {
	typealias Slim = MLS.Slim
	typealias Package = Slim.KeyPackage

	private static func entries(_ signer: Fixture.Signer, count: Int) throws
		-> [Package.BatchEntry]
	{
		try (0..<count).map { index in
			Package.BatchEntry(
				initKey: try signer.hpkePublicKey(),
				encryptionKey: try signer.hpkePublicKey(),
				lifetime: MLS.Lifetime(notBefore: UInt64(index), notAfter: 1000),
				capabilities: Fixture.capabilities(signer.suite, extensions: []))
		}
	}

	private static func make(
		_ signer: Fixture.Signer, entries: [Package.BatchEntry],
		sign: MLS.SigningClosure? = nil
	) throws -> (keyPackages: [Slim.KeyPackage], carrier: Slim.LargeObjectCarrier) {
		try Package.makeBatch(
			entries, signatureKey: signer.publicKey, credential: signer.credential,
			sign: sign ?? signer.signingClosure, using: signer.provider)
	}

	/// The batch signature's content, recomputed from the packages alone.
	private static func batchTBS(
		of keyPackages: [Slim.KeyPackage], signer: Fixture.Signer
	) throws -> Slim.KeyPackageBatchTBS {
		let provider = signer.provider
		let hashes = try keyPackages.map {
			try $0.leafNode.toBeSigned(placement: .keyPackage).merkleLeafHash(
				using: provider)
		}
		let outer = keyPackages[0].outerKeyPackage
		return Slim.KeyPackageBatchTBS(
			version: outer.version, cipherSuite: outer.cipherSuite,
			signatureKeyRef: try signer.signatureKeyRef,
			treeSize: UInt32(keyPackages.count),
			merkleRoot: try Slim.KeyPackageMerkle.root(over: hashes, using: provider))
	}

	private static func dictionary(of leaf: Slim.LeafNode) throws
		-> MLS.Extensions.AppDataDictionary
	{
		let found = leaf.extensions.filter { $0.type == Fixture.appDataDictionaryType }
		#expect(found.count == 1)
		return try MLS.Extensions.AppDataDictionary(mlsEncoded: #require(found.first).data)
	}

	@Test(
		"Every package of a batch resolves from its carrier and validates",
		arguments: Fixture.suites, [1, 2, 3, 5])
	func batchRoundTrip(suite: MLS.CipherSuite, size: Int) throws {
		let signer = try Fixture.Signer(suite)
		let entries = try Self.entries(signer, count: size)
		let (keyPackages, carrier) = try Self.make(signer, entries: entries)
		let resolver = try Fixture.resolver(carrier, using: signer.provider)
		#expect(keyPackages.count == size)
		for (index, keyPackage) in keyPackages.enumerated() {
			let resolved = try Slim.ResolvedKeyPackage(
				resolving: keyPackage, from: resolver, using: signer.provider)
			try resolved.validate(
				groupContext: MLS.GroupContext(
					version: .mls10, cipherSuite: suite, groupID: Data([1]),
					epoch: 0,
					treeHash: Data(), confirmedTranscriptHash: Data(),
					extensions: []),
				roster: MLS.GroupEngine.LeafPolicyRoster(
					groupRequirements: nil,
					memberCredentialTypes: [.init(.basic)],
					memberCapabilities: [Fixture.capabilities(suite)]),
				currentTime: 500, using: signer.provider)
			#expect(resolved.initKey == entries[index].initKey)
			#expect(resolved.leaf.encryptionKey == entries[index].encryptionKey)
			#expect(resolved.leaf.signatureKey == signer.publicKey)
			#expect(resolved.leaf.credential == signer.credential)
			#expect(keyPackage.outerKeyPackage.version == .mls10)
			#expect(keyPackage.outerKeyPackage.cipherSuite == suite)
			#expect(keyPackage.leafNode.source == .keyPackage(entries[index].lifetime))
			#expect(keyPackage.leafNode.proof?.leafIndex == UInt32(index))
			#expect(keyPackage.leafNode.proof?.treeSize == UInt32(size))
		}
	}

	@Test("Every package in a batch references the one batch signature")
	func batchSharesOneSignatureReference() throws {
		let signer = try Fixture.Signer(.init(id: 0x0001))
		let (keyPackages, carrier) = try Self.make(
			signer, entries: try Self.entries(signer, count: 3))
		let signature = try #require(carrier.signatures.first)
		#expect(carrier.signatures.count == 1)
		let reference = try Slim.SignatureRef.compute(
			for: signature, using: signer.provider)
		#expect(
			keyPackages.map(\.leafNode.signatureRef)
				== Array(repeating: reference, count: 3))

		// The signature is over the root of the Merkle tree of these leaves.
		let tbs = try Self.batchTBS(of: keyPackages, signer: signer)
		let valid = try MLS.verifyWithLabel(
			signer.provider, publicKey: signer.publicKey,
			label: Slim.Draft01.SignatureLabel.keyPackageBatch,
			content: tbs.mlsEncoded(),
			signature: signature.data)
		#expect(valid)
		for keyPackage in keyPackages {
			let proof = try #require(keyPackage.leafNode.proof)
			let leafHash = try keyPackage.leafNode.toBeSigned(placement: .keyPackage)
				.merkleLeafHash(using: signer.provider)
			#expect(
				try Slim.KeyPackageMerkle.reconstructedRoot(
					from: proof, leafHash: leafHash, using: signer.provider)
					== tbs.merkleRoot)
		}
	}

	@Test("The carrier holds exactly the keys, credential and signature the batch references")
	func carrierHoldsExactlyTheReferencedObjects() throws {
		let signer = try Fixture.Signer(.init(id: 0x0001))
		let entries = try Self.entries(signer, count: 3)
		let (keyPackages, carrier) = try Self.make(signer, entries: entries)
		#expect(
			carrier.hpkePublicKeys
				== entries.flatMap { [$0.initKey, $0.encryptionKey] })
		#expect(carrier.signaturePublicKeys == [signer.publicKey])
		#expect(carrier.credentials == [signer.credential])
		#expect(carrier.signatures.count == 1)
		#expect(carrier.hpkeCiphertexts.isEmpty)

		// And the packages name those objects.
		let provider = signer.provider
		for (index, keyPackage) in keyPackages.enumerated() {
			let leaf = keyPackage.leafNode
			#expect(
				keyPackage.outerKeyPackage.initKeyRef
					== (try .compute(
						for: entries[index].initKey, using: provider)))
			#expect(
				leaf.encryptionKeyRef
					== (try .compute(
						for: entries[index].encryptionKey, using: provider))
			)
			#expect(leaf.signatureKeyRef == (try signer.signatureKeyRef))
			#expect(leaf.credentialRef == (try signer.credentialRef))
		}
	}

	@Test("Each leaf's app_data_dictionary holds the hash of its own outer package")
	func leafCarriesItsOuterKeyPackageHash() throws {
		let signer = try Fixture.Signer(.init(id: 0x0001))
		var entries = try Self.entries(signer, count: 2)
		for index in entries.indices {
			entries[index].outerExtensions = [
				MLS.Extension(
					type: .init(rawValue: 0x7F03), data: Data([UInt8(index)]))
			]
		}
		let (keyPackages, _) = try Self.make(signer, entries: entries)
		var hashes: Set<Data> = []
		for (index, keyPackage) in keyPackages.enumerated() {
			let outerExtensions = keyPackage.outerKeyPackage.extensions
			#expect(outerExtensions == entries[index].outerExtensions)
			let components = try Self.dictionary(of: keyPackage.leafNode).components
			#expect(components.count == 1)
			let value = try #require(
				components[Slim.Draft01.ComponentID.outerKeyPackageHash])
			let hash = try Slim.OuterKeyPackageHash(mlsEncoded: value)
			#expect(
				hash
					== (try .compute(
						for: keyPackage.outerKeyPackage,
						using: signer.provider)))
			hashes.insert(hash.value)
		}
		#expect(hashes.count == 2)
	}

	@Test("A caller's app_data_dictionary keeps its components and gains the outer hash")
	func existingAppDataDictionaryIsExtended() throws {
		let signer = try Fixture.Signer(.init(id: 0x0001))
		let other = MLS.Extension(type: .init(rawValue: 0x7F01), data: Data([1, 2]))
		let component = MLS.Extensions.ComponentID(0x9000)
		var entry = try Self.entries(signer, count: 1)[0]
		// A stale outer hash the caller supplied is replaced, not kept.
		let supplied = MLS.Extensions.AppDataDictionary([
			component: Data([7]),
			Slim.Draft01.ComponentID.outerKeyPackageHash: Data([0, 0]),
		])
		entry.leafExtensions = [
			other,
			MLS.Extension(
				type: Fixture.appDataDictionaryType, data: try supplied.mlsEncoded()
			),
		]
		let (keyPackages, _) = try Self.make(signer, entries: [entry])
		let leaf = keyPackages[0].leafNode
		#expect(leaf.extensions.count == 2)
		#expect(leaf.extensions[0] == other)
		let components = try Self.dictionary(of: leaf).components
		#expect(components[component] == Data([7]))
		let hash = try Slim.OuterKeyPackageHash.compute(
			for: keyPackages[0].outerKeyPackage, using: signer.provider)
		#expect(
			components[Slim.Draft01.ComponentID.outerKeyPackageHash]
				== (try hash.mlsEncoded()))
		#expect(components.count == 2)
	}

	@Test("Each leaf advertises app_data_dictionary in its capabilities")
	func capabilitiesListAppDataDictionary() throws {
		let signer = try Fixture.Signer(.init(id: 0x0001))
		let unrelated = MLS.ExtensionType(rawValue: 0x7F02)
		var missing = try Self.entries(signer, count: 1)[0]
		missing.capabilities.extensions = [unrelated]
		var listed = try Self.entries(signer, count: 1)[0]
		listed.capabilities.extensions = [Fixture.appDataDictionaryType, unrelated]
		let (keyPackages, _) = try Self.make(signer, entries: [missing, listed])
		#expect(
			keyPackages[0].leafNode.capabilities.extensions
				== [unrelated, Fixture.appDataDictionaryType])
		#expect(
			keyPackages[1].leafNode.capabilities.extensions
				== [Fixture.appDataDictionaryType, unrelated])
	}

	@Test("A batch with no entries is rejected")
	func emptyBatchIsRejected() throws {
		let signer = try Fixture.Signer(.init(id: 0x0001))
		#expect(throws: Slim.KeyPackageMerkleError.emptyBatch) {
			try Self.make(signer, entries: [])
		}
	}

	@Test("The batch is signed once, with the leaf-node role")
	func signIsCalledOnceAsLeafNode() throws {
		let signer = try Fixture.Signer(.init(id: 0x0001))
		let requests = Locked<[MLS.SigningRequest]>([])
		let recording: MLS.SigningClosure = { request in
			requests.withLock { $0.append(request) }
			return try signer.signingClosure(request)
		}
		let (keyPackages, _) = try Self.make(
			signer, entries: try Self.entries(signer, count: 3), sign: recording)
		let seen = requests.withLock { $0 }
		#expect(seen.count == 1)
		#expect(seen.first?.role == .leafNode)
		let tbs = try Self.batchTBS(of: keyPackages, signer: signer)
		#expect(
			seen.first?.signContent
				== (try MLS.signContentBytes(
					label: Slim.Draft01.SignatureLabel.keyPackageBatch,
					content: tbs.mlsEncoded())))
	}
}
