import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import SecretBytes
import Testing

/// Creating a one-member MLS.Slim group.
@Suite struct GroupCreateTests {
	@Test(
		"a created group is at epoch 0 and its GroupContext carries slim_mls",
		arguments: Fixture.suites)
	func createdGroupIsEpochZeroWithSlimExtension(suite: MLS.CipherSuite) throws {
		let alice = try Fixture.member(suite)
		let extra = MLS.Extension(type: .init(rawValue: 0xF0F0), data: Data([1]))
		let group = try alice.create(groupID: Data("g".utf8), extensions: [extra])

		#expect(group.epoch == 0)
		#expect(group.context.epoch == 0)
		#expect(group.context.groupID == Data("g".utf8))
		#expect(group.context.cipherSuite == suite)
		#expect(group.context.confirmedTranscriptHash.isEmpty)
		#expect(group.context.extensions == [extra, MLS.Slim.slimMLSExtension])

		let explicit = try alice.create(extensions: [MLS.Slim.slimMLSExtension])
		#expect(explicit.context.extensions == [MLS.Slim.slimMLSExtension])
		let wrongBody = MLS.Extension(
			type: MLS.Slim.Draft01.ExtensionType.slimMLS, data: Data([9]))
		let replaced = try alice.create(extensions: [wrongBody])
		#expect(replaced.context.extensions == [MLS.Slim.slimMLSExtension])
		#expect(throws: MLS.WireError.duplicateExtensionType(extra.type)) {
			try alice.create(extensions: [extra, extra])
		}
	}

	@Test("the creator is leaf 0 in the roster with its credential and signature key")
	func createdGroupHoldsOwnLeafAndKey() throws {
		let alice = try Fixture.member()
		let group = try alice.create()

		#expect(group.myLeafIndex == MLS.LeafIndex(value: 0))
		#expect(group.roster.map(\.leaf) == [MLS.LeafIndex(value: 0)])
		let presentation = try #require(group.roster.first?.presentation)
		#expect(presentation.credential == alice.signer.credential)
		#expect(presentation.signatureKey == alice.signer.publicKey)
	}

	@Test(
		"create throws slimMLSExtensionRequired for a creator leaf that does not list slim_mls in its capabilities"
	)
	func createRequiresSlimCapability() throws {
		let suite = MLS.CipherSuite(id: 0x0001)
		let alice = try Fixture.member(suite, capabilities: Fixture.capabilities(suite))
		#expect(throws: MLS.Slim.WireRuleError.slimMLSExtensionRequired) {
			try alice.create()
		}
	}

	@Test("create rejects a KeyPackage whose batch signature or proof does not verify")
	func createRejectsUnverifiableKeyPackage() throws {
		let suite = MLS.CipherSuite(id: 0x0001)
		let alice = try Fixture.Signer(suite)
		let mallory = try Fixture.Signer(suite, identity: "mallory")
		var entry = try Fixture.entry(alice)
		entry.capabilities = Fixture.slimCapabilities(suite)

		func create(_ batch: Fixture.HandBatch, _ keyPackage: MLS.Slim.KeyPackage) throws {
			_ = try MLS.Slim.Group.create(
				alice.provider, groupID: Data("g".utf8), keyPackage: keyPackage,
				carrier: batch.carrier,
				leafSecretKey: try alice.provider.hpkeGenerateKeyPair().0,
				epochSecret: SecretBytes(randomByteCount: alice.provider.hashSize),
				lifetimeCheck: .unchecked)
		}

		let forged = try Fixture.handBatch(alice, entries: [entry], signingWith: mallory)
		expectSignatureFailure { try create(forged, forged.keyPackages[0]) }

		let honest = try Fixture.handBatch(alice, entries: [entry])
		try create(honest, honest.keyPackages[0])
		let nh = alice.provider.hashSize
		let badProof = try honest.keyPackages[0].leafNode.replacing(
			proof: MLS.Slim.KeyPackageMerkleProof(
				leafIndex: 0, treeSize: 2, path: [Data(repeating: 7, count: nh)]))
		var tampered = honest.keyPackages[0]
		tampered.leafNode = badProof
		expectSignatureFailure { try create(honest, tampered) }
	}

	@Test("create throws UnresolvedReferences when the carrier lacks the KeyPackage's objects")
	func createRejectsUnresolvedKeyPackage() throws {
		let alice = try Fixture.member()
		let leaf = alice.keyPackage.leafNode
		let provider = alice.provider
		var withoutCredential = alice.carrier
		withoutCredential.credentials = []
		var withoutKey = alice.carrier
		withoutKey.hpkePublicKeys = try alice.carrier.hpkePublicKeys.filter {
			try MLS.Slim.HPKEPublicKeyRef.compute(for: $0, using: provider)
				!= leaf.encryptionKeyRef
		}

		func create(_ carrier: MLS.Slim.LargeObjectCarrier) throws {
			_ = try MLS.Slim.Group.create(
				provider, groupID: Data("g".utf8), keyPackage: alice.keyPackage,
				carrier: carrier, leafSecretKey: alice.leafSecretKey,
				epochSecret: SecretBytes(randomByteCount: provider.hashSize),
				lifetimeCheck: .unchecked)
		}
		#expect(
			throws: MLS.Slim.UnresolvedReferences(
				missing: [MLS.Slim.ReferenceID(leaf.credentialRef)])
		) { try create(withoutCredential) }
		#expect(
			throws: MLS.Slim.UnresolvedReferences(
				missing: [MLS.Slim.ReferenceID(leaf.encryptionKeyRef)])
		) { try create(withoutKey) }
	}
}
