import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSGroupEngine
import MLSProfileSlim
import MLSVocabulary
import Testing

/// Resolving slim leaves, KeyPackages and proposals: unresolved stays distinct from
/// invalid (-01 §6).
@Suite struct ResolutionTests {
	typealias Slim = MLS.Slim

	struct Marker: Error {}
	/// A replacement authentication that rejects every leaf with `Marker`.
	static let rejecting = Slim.LeafAuthentication { _, _, _ in throw Marker() }

	private func expectRejecting(
		_ leaf: Slim.ResolvedLeafNode, using provider: any MLS.CipherSuiteProvider
	) {
		#expect(throws: Marker.self) {
			try leaf.authentication.verify(leaf, Self.placement, provider)
		}
	}
	static let placement = Slim.LeafNode.Placement.inGroup(
		groupID: Data([0x01]), leafIndex: MLS.LeafIndex(value: 0))

	private func referenceIDs(of leaf: Slim.LeafNode, withEncryptionKey: Bool = false)
		-> Set<Slim.ReferenceID>
	{
		var ids: Set<Slim.ReferenceID> = [
			Slim.ReferenceID(leaf.signatureKeyRef),
			Slim.ReferenceID(leaf.credentialRef),
			Slim.ReferenceID(leaf.signatureRef),
		]
		if withEncryptionKey { ids.insert(Slim.ReferenceID(leaf.encryptionKeyRef)) }
		return ids
	}

	@Test(
		"A leaf resolves once its signature key, credential and signature are supplied",
		arguments: Fixture.suites)
	func resolvesLeafWithEveryRequiredObject(suite: MLS.CipherSuite) throws {
		let signer = try Fixture.Signer(suite)
		let (leaf, objects) = try Fixture.signedLeaf(signer, placement: Self.placement)
		let resolved = try Slim.ResolvedLeafNode(
			resolving: leaf,
			from: Fixture.resolver(objects, using: signer.provider),
			using: signer.provider)
		#expect(resolved.leafNode == leaf)
		#expect(resolved.signatureKey == signer.publicKey)
		#expect(resolved.credential == signer.credential)
		#expect(resolved.signature == objects.signatures[0])
		#expect(resolved.encryptionKey == objects.hpkePublicKeys[0])
	}

	@Test("A leaf whose HPKE key is not supplied resolves with no encryption key")
	func encryptionKeyIsOptional() throws {
		let signer = try Fixture.Signer(.init(id: 0x0001))
		var (leaf, objects) = try Fixture.signedLeaf(signer, placement: Self.placement)
		objects.hpkePublicKeys = []
		let resolved = try Slim.ResolvedLeafNode(
			resolving: leaf, from: Fixture.resolver(objects, using: signer.provider),
			using: signer.provider)
		#expect(resolved.encryptionKey == nil)
		#expect(resolved.view.encryptionKey == leaf.encryptionKeyRef)
	}

	@Test("UnresolvedReferences names every missing required reference at once")
	func unresolvedListsEveryMissingReference() throws {
		let signer = try Fixture.Signer(.init(id: 0x0001))
		var (leaf, objects) = try Fixture.signedLeaf(signer, placement: Self.placement)
		let provider = signer.provider
		let empty = Slim.LargeObjectResolver()
		let none = #expect(throws: Slim.UnresolvedReferences.self) {
			try Slim.ResolvedLeafNode(resolving: leaf, from: empty, using: provider)
		}
		#expect(none?.missing == referenceIDs(of: leaf))
		#expect(
			Set(try #require(none).missing.map(\.kind))
				== [.signaturePublicKey, .credential, .signature])

		objects.credentials = []
		let some = #expect(throws: Slim.UnresolvedReferences.self) {
			try Slim.ResolvedLeafNode(
				resolving: leaf, from: Fixture.resolver(objects, using: provider),
				using: provider)
		}
		#expect(some?.missing == [Slim.ReferenceID(leaf.credentialRef)])
	}

	@Test("An object whose hash does not match is never used: unresolved, not invalid")
	func substitutedObjectStaysUnresolved() throws {
		let signer = try Fixture.Signer(.init(id: 0x0001))
		let provider = signer.provider
		var (leaf, objects) = try Fixture.signedLeaf(signer, placement: Self.placement)
		objects.credentials = [.basic(identity: Data("mallory".utf8))]
		objects.signaturePublicKeys = [try Fixture.Signer(.init(id: 0x0001)).publicKey]
		objects.signatures = [Slim.Signature(Data(repeating: 0x00, count: 64))]
		let error = #expect(throws: Slim.UnresolvedReferences.self) {
			try Slim.ResolvedLeafNode(
				resolving: leaf, from: Fixture.resolver(objects, using: provider),
				using: provider)
		}
		#expect(error?.missing == referenceIDs(of: leaf))
	}

	@Test("A reference of the wrong length is invalid, not unresolved")
	func wrongLengthReferenceIsInvalid() throws {
		let signer = try Fixture.Signer(.init(id: 0x0001))
		let provider = signer.provider
		let (leaf, _) = try Fixture.signedLeaf(signer, placement: Self.placement)
		let badCredential = Slim.CredentialRef(Data([1, 2, 3, 4, 5]))
		let tbs = try Slim.LeafNodeTBS(
			encryptionKeyRef: leaf.encryptionKeyRef,
			signatureKeyRef: leaf.signatureKeyRef,
			credentialRef: badCredential, capabilities: leaf.capabilities,
			source: leaf.source, extensions: leaf.extensions, placement: Self.placement)
		let malformed = try Slim.LeafNode(
			tbs: tbs, signatureRef: leaf.signatureRef, proof: nil)
		// The other required objects are missing too: invalid still wins.
		let invalid = #expect(throws: Slim.InvalidReference.self) {
			try Slim.ResolvedLeafNode(
				resolving: malformed, from: Slim.LargeObjectResolver(),
				using: provider)
		}
		#expect(invalid == .lengthMismatch(expected: provider.hashSize, actual: 5))

		// An optional object's reference is still checked: the HPKE key's, the
		// init key's.
		let (_, objects) = try Fixture.signedLeaf(signer, placement: Self.placement)
		let badKeyTBS = try Slim.LeafNodeTBS(
			encryptionKeyRef: Slim.HPKEPublicKeyRef(Data([1, 2, 3, 4, 5])),
			signatureKeyRef: leaf.signatureKeyRef, credentialRef: leaf.credentialRef,
			capabilities: leaf.capabilities, source: leaf.source,
			extensions: leaf.extensions, placement: Self.placement)
		let badKey = try Slim.LeafNode(
			tbs: badKeyTBS, signatureRef: leaf.signatureRef, proof: nil)
		let resolver = try Fixture.resolver(objects, using: provider)
		let invalidKey = #expect(throws: Slim.InvalidReference.self) {
			try Slim.ResolvedLeafNode(
				resolving: badKey, from: resolver, using: provider)
		}
		#expect(invalidKey == .lengthMismatch(expected: provider.hashSize, actual: 5))

		// The package is otherwise valid on its face: its outer hash covers the
		// short init key reference.
		var batch = try Fixture.handBatch(signer)
		var package = batch.keyPackages[0]
		package.outerKeyPackage.initKeyRef = Slim.HPKEPublicKeyRef(Data([9]))
		let packageLeaf = package.leafNode
		let hashEntry = try Fixture.outerHashEntry(
			for: package.outerKeyPackage, using: provider)
		let packageTBS = try Slim.LeafNodeTBS(
			encryptionKeyRef: packageLeaf.encryptionKeyRef,
			signatureKeyRef: packageLeaf.signatureKeyRef,
			credentialRef: packageLeaf.credentialRef,
			capabilities: packageLeaf.capabilities,
			source: packageLeaf.source,
			extensions: [try Fixture.appDataExtension([hashEntry])],
			placement: .keyPackage)
		package.leafNode = try Slim.LeafNode(
			tbs: packageTBS, signatureRef: packageLeaf.signatureRef,
			proof: packageLeaf.proof)
		batch.keyPackages[0] = package
		let invalidInitKey = #expect(throws: Slim.InvalidReference.self) {
			try batch.resolved()
		}
		#expect(invalidInitKey == .lengthMismatch(expected: provider.hashSize, actual: 1))
	}

	@Test("A leaf unresolved earlier resolves once the missing objects are added")
	func lateSupplyResolves() throws {
		let signer = try Fixture.Signer(.init(id: 0x0001))
		let provider = signer.provider
		let (leaf, objects) = try Fixture.signedLeaf(signer, placement: Self.placement)
		var resolver = Slim.LargeObjectResolver()
		#expect(throws: Slim.UnresolvedReferences.self) {
			try Slim.ResolvedLeafNode(resolving: leaf, from: resolver, using: provider)
		}
		try resolver.add(objects, using: provider)
		let resolved = try Slim.ResolvedLeafNode(
			resolving: leaf, from: resolver, using: provider)
		#expect(resolved.signatureKey == signer.publicKey)
	}

	@Test("A KeyPackage resolves without its init key, and carries it when supplied")
	func keyPackageInitKeyIsOptional() throws {
		let signer = try Fixture.Signer(.init(id: 0x0001))
		let provider = signer.provider
		let batch = try Fixture.handBatch(signer)
		var withoutInitKey = batch.carrier
		withoutInitKey.hpkePublicKeys = batch.encryptionKeys
		let bare = try Slim.ResolvedKeyPackage(
			resolving: batch.keyPackages[0],
			from: Fixture.resolver(withoutInitKey, using: provider), using: provider)
		#expect(bare.initKey == nil)
		#expect(bare.leaf.encryptionKey == batch.encryptionKeys[0])

		let full = try batch.resolved()
		#expect(full.initKey == batch.initKeys[0])
		#expect(full.keyPackage == batch.keyPackages[0])
	}

	@Test("Each wire proposal maps to its resolved arm, Add and Update objects resolved")
	func proposalArmsResolve() throws {
		let signer = try Fixture.Signer(.init(id: 0x0001))
		let provider = signer.provider
		let batch = try Fixture.handBatch(signer)
		let (leaf, objects) = try Fixture.signedLeaf(signer, placement: Self.placement)
		let resolver = try Fixture.resolver(batch.carrier, objects, using: provider)
		func resolve(_ proposal: Slim.Proposal) throws -> Slim.ResolvedProposal {
			try Slim.ResolvedProposal(
				resolving: proposal, from: resolver, using: provider,
				authentication: Self.rejecting)
		}

		guard case .add(let added) = try resolve(.add(batch.keyPackages[0])) else {
			Issue.record("add did not resolve to .add")
			return
		}
		#expect(added.keyPackage == batch.keyPackages[0])
		#expect(added.initKey == batch.initKeys[0])

		guard case .update(let updated) = try resolve(.update(leaf)) else {
			Issue.record("update did not resolve to .update")
			return
		}
		#expect(updated.leafNode == leaf)
		#expect(updated.signatureKey == signer.publicKey)
		expectRejecting(updated, using: provider)

		guard case .remove(let removed) = try resolve(.remove(MLS.LeafIndex(value: 3)))
		else {
			Issue.record("remove did not resolve to .remove")
			return
		}
		#expect(removed == MLS.LeafIndex(value: 3))

		let psk = MLS.PreSharedKeyIdentifier.external(
			pskID: Data([1]), nonce: Data(repeating: 2, count: 32))
		guard case .preSharedKey(let resolvedPSK) = try resolve(.preSharedKey(psk))
		else {
			Issue.record("preSharedKey did not resolve")
			return
		}
		#expect(resolvedPSK == psk)

		let reInit = MLS.ReInitProposal(
			groupID: Data([9]), version: .mls10, cipherSuite: signer.suite,
			extensions: [])
		guard case .reInit(let resolvedReInit) = try resolve(.reInit(reInit)) else {
			Issue.record("reInit did not resolve")
			return
		}
		#expect(resolvedReInit == reInit)

		let externalInit = MLS.ExternalInitProposal(kemOutput: Data([7, 7]))
		guard
			case .externalInit(let resolvedExternal) = try resolve(
				.externalInit(externalInit))
		else {
			Issue.record("externalInit did not resolve")
			return
		}
		#expect(resolvedExternal == externalInit)

		let extensions = [MLS.Extension(type: .init(rawValue: 0x7F01), data: Data([1]))]
		guard
			case .groupContextExtensions(let resolvedExtensions) = try resolve(
				.groupContextExtensions(extensions))
		else {
			Issue.record("groupContextExtensions did not resolve")
			return
		}
		#expect(resolvedExtensions == extensions)

		let update = MLS.Extensions.AppDataUpdate(
			componentID: Slim.Draft01.ComponentID.outerKeyPackageHash,
			operation: .update(Data([5])))
		guard case .appDataUpdate(let resolvedUpdate) = try resolve(.appDataUpdate(update))
		else {
			Issue.record("appDataUpdate did not resolve")
			return
		}
		#expect(resolvedUpdate == update)
	}

	@Test("A classified custom proposal resolves to an add or update, else stays opaque")
	func customClassifierYieldsAddUpdateOrOpaque() throws {
		let signer = try Fixture.Signer(.init(id: 0x0001))
		let provider = signer.provider
		let batch = try Fixture.handBatch(signer)
		let (leaf, objects) = try Fixture.signedLeaf(signer, placement: Self.placement)
		let resolver = try Fixture.resolver(batch.carrier, objects, using: provider)
		let type = MLS.ProposalType(rawValue: 0xF001)
		let body = Data([0xAB, 0xCD])
		func resolve(_ classifier: Slim.CustomProposalClassifier) throws
			-> Slim.ResolvedProposal
		{
			try Slim.ResolvedProposal(
				resolvingCustom: type, body: body, from: resolver, using: provider,
				classifier: classifier, authentication: Self.rejecting)
		}

		guard
			case .customAdd(let addType, let added) = try resolve(
				.init { _, _ in .add(batch.keyPackages[0]) })
		else {
			Issue.record("classifier .add did not give customAdd")
			return
		}
		#expect(addType == type)
		#expect(added.keyPackage == batch.keyPackages[0])

		guard
			case .customUpdate(let updateType, let updated) = try resolve(
				.init { _, _ in .update(leaf) })
		else {
			Issue.record("classifier .update did not give customUpdate")
			return
		}
		#expect(updateType == type)
		#expect(updated.leafNode == leaf)
		expectRejecting(updated, using: provider)

		guard case .custom(let opaqueType, let opaqueBody) = try resolve(.opaque) else {
			Issue.record("opaque classifier did not give custom")
			return
		}
		#expect(opaqueType == type)
		#expect(opaqueBody == body)

		let recorded = Slim.CustomProposalClassifier { seenType, seenBody in
			#expect(seenType == type)
			#expect(seenBody == body)
			return nil
		}
		_ = try resolve(recorded)
	}

	@Test("A custom proposal at a default type is rejected, whatever the classifier says")
	func customClassifierCannotReshapeDefaultTypes() throws {
		let signer = try Fixture.Signer(.init(id: 0x0001))
		let provider = signer.provider
		let batch = try Fixture.handBatch(signer)
		let resolver = try Fixture.resolver(batch.carrier, using: provider)
		let reshaping = Slim.CustomProposalClassifier { _, _ in .add(batch.keyPackages[0]) }
		for type in (1...7).map({ MLS.ProposalType(rawValue: $0) }) {
			#expect(throws: MLS.GroupError.customProposalUsesDefaultType(type)) {
				try Slim.ResolvedProposal(
					resolvingCustom: type, body: Data(), from: resolver,
					using: provider,
					classifier: reshaping)
			}
		}
	}

	@Test("A leaf's view holds its resolved credential, signature key and key reference")
	func viewCarriesResolvedFields() throws {
		let signer = try Fixture.Signer(.init(id: 0x0001))
		let (leaf, objects) = try Fixture.signedLeaf(
			signer, source: .commit(parentHash: Data([0x0F])),
			placement: Self.placement,
			extensions: [MLS.Extension(type: .init(rawValue: 0x7F01), data: Data([1]))])
		let resolved = try Slim.ResolvedLeafNode(
			resolving: leaf, from: Fixture.resolver(objects, using: signer.provider),
			using: signer.provider)
		let view = resolved.view
		#expect(view.credential == signer.credential)
		#expect(view.signatureKey == signer.publicKey)
		#expect(view.encryptionKey == leaf.encryptionKeyRef)
		#expect(view.capabilities == leaf.capabilities)
		#expect(view.source == leaf.source)
		#expect(view.extensions == leaf.extensions)
	}
}
