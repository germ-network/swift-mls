import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSGroupEngine
import MLSProfileSlim
import MLSTreeMath
import MLSVocabulary
import Testing

/// Slim leaf authentication (-01 §5.1, §7.1).
@Suite struct LeafAuthenticationTests {
	typealias Slim = MLS.Slim
	static let groupID = Data([0x0A, 0x0B])
	static let index = MLS.LeafIndex(value: 2)
	static let placement = Slim.LeafNode.Placement.inGroup(
		groupID: groupID, leafIndex: index)
	static let suiteOne = MLS.CipherSuite(id: 0x0001)

	struct Marker: Error {}

	private func resolve(
		_ leaf: Slim.LeafNode, with carrier: Slim.LargeObjectCarrier,
		using provider: any MLS.CipherSuiteProvider,
		authentication: Slim.LeafAuthentication = .standard
	) throws -> Slim.ResolvedLeafNode {
		try Slim.ResolvedLeafNode(
			resolving: leaf, from: Fixture.resolver(carrier, using: provider),
			using: provider,
			authentication: authentication)
	}

	private func signed(
		_ signer: Fixture.Signer, source: MLS.LeafNodeSource,
		authentication: Slim.LeafAuthentication = .standard,
		signingWith other: Fixture.Signer? = nil
	) throws -> Slim.ResolvedLeafNode {
		let (leaf, objects) = try Fixture.signedLeaf(
			signer, source: source, placement: Self.placement, signingWith: other)
		return try resolve(
			leaf, with: objects, using: signer.provider, authentication: authentication)
	}

	private let sources: [MLS.LeafNodeSource] = [.update, .commit(parentHash: Data([0x0F]))]

	@Test(
		"An update or commit leaf verifies at the group and leaf index it signed",
		arguments: Fixture.suites)
	func updateAndCommitLeavesVerifyAtTheirPlacement(suite: MLS.CipherSuite) throws {
		let signer = try Fixture.Signer(suite)
		for source in sources {
			let leaf = try signed(signer, source: source)
			try leaf.verify(
				inGroup: Self.groupID, at: Self.index, using: signer.provider)
			try leaf.verifyLeafSignature(at: Self.placement, using: signer.provider)
		}
	}

	@Test("An update or commit leaf fails at another group or leaf index")
	func wrongGroupOrIndexFails() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let provider = signer.provider
		for source in sources {
			let leaf = try signed(signer, source: source)
			expectSignatureFailure {
				try leaf.verify(
					inGroup: Data([0x0A, 0x0C]), at: Self.index, using: provider
				)
			}
			expectSignatureFailure {
				try leaf.verify(
					inGroup: Self.groupID, at: MLS.LeafIndex(value: 3),
					using: provider)
			}
			let forged = try signed(
				signer, source: source, signingWith: Fixture.Signer(Self.suiteOne))
			expectSignatureFailure {
				try forged.verify(
					inGroup: Self.groupID, at: Self.index, using: provider)
			}
		}
		// The signature check is not for a key_package leaf, and an update or commit
		// leaf has no KeyPackage to sit in.
		let batch = try Fixture.handBatch(signer)
		let keyPackageLeaf = try batch.resolved().leaf
		#expect(throws: MLS.GroupError.wrongLeafNodeSource) {
			try keyPackageLeaf.verifyLeafSignature(at: .keyPackage, using: provider)
		}
		let updateLeaf = try signed(signer, source: .update)
		#expect(throws: Slim.LeafNodeError.sourceNotKeyPackage) {
			try updateLeaf.verifyLeafSignature(at: .keyPackage, using: provider)
		}
	}

	@Test(
		"A key_package leaf verifies by its Merkle proof and the batch signature",
		arguments: Fixture.suites)
	func keyPackageLeafVerifiesByProofAndBatchSignature(suite: MLS.CipherSuite) throws {
		let signer = try Fixture.Signer(suite)
		let batch = try Fixture.handBatch(signer, count: 3)
		for index in batch.keyPackages.indices {
			let leaf = try batch.resolved(at: index).leaf
			// The leaf carries no group binding: any placement verifies.
			try leaf.verify(
				inGroup: Self.groupID, at: Self.index, using: signer.provider)
			try leaf.verify(
				inGroup: Data(), at: MLS.LeafIndex(value: 0), using: signer.provider
			)
			try leaf.verifyBatchSignature(
				version: .mls10, cipherSuite: suite, using: signer.provider)
		}
	}

	@Test("A key_package leaf with a tampered proof fails")
	func tamperedProofFails() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let provider = signer.provider
		let batch = try Fixture.handBatch(signer, count: 3)
		let original = batch.keyPackages[0].leafNode
		let proof = try #require(original.proof)
		func leaf(with proof: Slim.KeyPackageMerkleProof) throws -> Slim.ResolvedLeafNode {
			try resolve(
				original.replacing(proof: .some(proof)), with: batch.carrier,
				using: provider)
		}
		func verify(_ proof: Slim.KeyPackageMerkleProof) throws {
			try leaf(with: proof).verify(
				inGroup: Self.groupID, at: Self.index, using: provider)
		}

		var flipped = proof
		flipped.path[0][flipped.path[0].startIndex] ^= 0x01
		expectSignatureFailure { try verify(flipped) }

		var otherIndex = proof
		otherIndex.leafIndex = 1
		expectSignatureFailure {
			try verify(otherIndex)
		}

		// A proof that reconstructs no root at all is a different failure.
		// Only the tree size inside the signed batch rejects a wider tree whose
		// proof walk consumes the same siblings.
		var wider = proof
		wider.treeSize = 4
		expectSignatureFailure { try verify(wider) }

		var short = proof
		short.path.removeLast()
		#expect(throws: Slim.KeyPackageError.invalidMerkleProof) { try verify(short) }
		var long = proof
		long.path.append(Data(repeating: 0, count: provider.hashSize))
		#expect(throws: Slim.KeyPackageError.invalidMerkleProof) { try verify(long) }
		var outOfRange = proof
		outOfRange.leafIndex = proof.treeSize
		#expect(throws: Slim.KeyPackageError.invalidMerkleProof) { try verify(outOfRange) }
		var empty = proof
		empty.treeSize = 0
		#expect(throws: Slim.KeyPackageError.invalidMerkleProof) { try verify(empty) }
	}

	@Test("A key_package leaf whose batch signature is not over its root fails")
	func forgedBatchSignatureFails() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let forged = try Fixture.handBatch(
			signer, count: 2, signingWith: Fixture.Signer(Self.suiteOne))
		let leaf = try forged.resolved().leaf
		expectSignatureFailure {
			try leaf.verify(
				inGroup: Self.groupID, at: Self.index, using: signer.provider)
		}
	}

	@Test("A key_package leaf in a tree verifies under the group's version and cipher suite")
	func treeLeafBatchUsesGroupCipherSuite() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let provider = signer.provider
		// Signed over another suite: valid only when verified under that suite.
		let batch = try Fixture.handBatch(signer, cipherSuite: .init(id: 0x0003))
		let leaf = batch.keyPackages[0].leafNode
		let resolved = try resolve(leaf, with: batch.carrier, using: provider)
		expectSignatureFailure {
			try resolved.verify(inGroup: Self.groupID, at: Self.index, using: provider)
		}
		try resolved.verifyBatchSignature(
			version: .mls10, cipherSuite: .init(id: 0x0003), using: provider)
		expectSignatureFailure {
			try resolved.verifyBatchSignature(
				version: .mls10, cipherSuite: signer.suite, using: provider)
		}
		expectSignatureFailure {
			try resolved.verifyBatchSignature(
				version: .init(id: 2), cipherSuite: .init(id: 0x0003),
				using: provider)
		}

		// And the group's suite is what `verify` supplies.
		let matching = try Fixture.handBatch(signer).resolved().leaf
		try matching.verify(inGroup: Self.groupID, at: Self.index, using: provider)
	}

	@Test("A replacement authentication alone decides an update or commit leaf")
	func overrideReplacesUpdateAndCommitSignatureCheck() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let provider = signer.provider
		for source in sources {
			// Signed by the wrong key, accepted by the override.
			let calls = Locked<[Slim.LeafNode.Placement]>([])
			let accepting = Slim.LeafAuthentication { _, placement, _ in
				calls.withLock { $0.append(placement) }
			}
			let forged = try signed(
				signer, source: source, authentication: accepting,
				signingWith: Fixture.Signer(Self.suiteOne))
			try forged.verify(inGroup: Self.groupID, at: Self.index, using: provider)
			#expect(calls.withLock { $0 } == [Self.placement])

			// Validly signed, rejected by the override.
			let rejecting = Slim.LeafAuthentication { _, _, _ in throw Marker() }
			let valid = try signed(signer, source: source, authentication: rejecting)
			#expect(throws: Marker.self) {
				try valid.verify(
					inGroup: Self.groupID, at: Self.index, using: provider)
			}
		}
	}

	@Test("A key_package leaf is checked by proof and batch signature, never an override")
	func overrideNeverAppliesToKeyPackageLeaves() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let provider = signer.provider
		let rejecting = Slim.LeafAuthentication { _, _, _ in throw Marker() }
		let accepting = Slim.LeafAuthentication { _, _, _ in }

		let batch = try Fixture.handBatch(signer)
		let valid = try resolve(
			batch.keyPackages[0].leafNode, with: batch.carrier, using: provider,
			authentication: rejecting)
		try valid.verify(inGroup: Self.groupID, at: Self.index, using: provider)

		let forged = try Fixture.handBatch(
			signer, signingWith: Fixture.Signer(Self.suiteOne))
		let leaf = try resolve(
			forged.keyPackages[0].leafNode, with: forged.carrier, using: provider,
			authentication: accepting)
		expectSignatureFailure {
			try leaf.verify(inGroup: Self.groupID, at: Self.index, using: provider)
		}
	}

	@Test(
		"An accepting authentication does not admit a single-signature leaf signed by another key"
	)
	func overrideDoesNotAdmitSingleSignatureLeafWithWrongKey() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let accepting = Slim.LeafAuthentication { _, _, _ in }
		let permissive = try Slim.Group.restore(
			from: try b.archive(), bob.provider, leafAuthentication: accepting,
			classifier: .opaque, postCommitCheck: nil)
		let sent = try Fixture.commit(a, alice)

		let stranger = try Fixture.Signer(Self.suiteOne)
		let forged = try Fixture.publicForgery(sent, alice) { $0.leafSigner = stranger }
		expectSignatureFailure {
			_ = try Fixture.receive(
				permissive, bob, forged.message, carrier: forged.carrier)
		}
		let honest = try Fixture.receive(permissive, bob, sent).applied
		#expect(honest.context == sent.after.context)
	}
}
