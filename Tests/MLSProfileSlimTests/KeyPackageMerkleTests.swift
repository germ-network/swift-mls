import Foundation
import MLSCodec
import MLSCrypto
import Testing

@testable import MLSProfileSlim

@Suite("SlimKeyPackage batch Merkle tree (draft-robert-mls-slim-01 §7.1)")
struct KeyPackageMerkleTests {
	typealias Slim = MLS.Slim

	/// Pins this package's HashWithLabel reading (RefHash shape, "MLS 1.0 "
	/// prefix) and §7.1's pairing and promotion rule. Leaves are
	/// `HashWithLabel("SlimKeyPackageLeaf", [i])` for i in 0..<width.
	/// Expected roots were computed independently (Python hashlib).
	@Test(
		"Merkle root known answers, odd widths promote the last node",
		arguments: [
			(
				UInt16(0x0001), 1,
				"759fe444ca90464f7098ddf26baa74ebdc37dd9fadb805b3756c1d059edaffdf"
			),
			(
				UInt16(0x0001), 2,
				"429aef39768b82c2dcabc22313f9c84bb41ba33c08018dd11f3650920b38f7a8"
			),
			(
				UInt16(0x0001), 3,
				"5b54976c33de36be150ebf4d8de5a208b7998b04b6007455fbe50819d925fce2"
			),
			(
				UInt16(0x0001), 5,
				"26a18a0c9b75ad373f7ed3732ef4b26e8bfe103cfe644f1314931152c2fb2a05"
			),
			(
				UInt16(0x0001), 7,
				"4c3e394e1c3a9f37097bc3822f3102025790ecd3c5fab41984b7ff81aa92696e"
			),
			(
				UInt16(0x0007), 1,
				"397de1a843783c984046433dc9cd54e2445dc02e001ba117e26973e2ec637db1f35fc3efe99e789034be83a45d526e24"
			),
			(
				UInt16(0x0007), 2,
				"be4f77f1cd2e7aa65b6d9694352e66195240f45973411280f10e7dfcf0afd5e2dfb54d6c13d0f9cd8c735d2fda857c5b"
			),
			(
				UInt16(0x0007), 3,
				"d586035a2782e93054784844281c7e088ac39db8962976d2dfeb195d8ab3e81c76fbdf6a46f35ace30ed755b08e81f19"
			),
			(
				UInt16(0x0007), 5,
				"34cafa17c859e25bb5f265f6c7237707e484f8e57f0d464fcbaa69ae66f0e1876a6751a73a8df0f51d3108a5471821b4"
			),
			(
				UInt16(0x0007), 7,
				"db13e6c9181d594ce4dcb6ab0ff0b27388b72aa37ed719346a0ce39d985c46d1180e30023d152aebbd16ed6dee06467f"
			),
			(
				UInt16(0x0005), 1,
				"7e95bab65392986569354fe08d15f73f5d77e31d24c4147589a0588334374605f56a6409148916e35c3eaf7378c8b7a22d917891a3e51bb5a1ae2e9f6f8b425f"
			),
			(
				UInt16(0x0005), 2,
				"9686f639f2fbdc475b7f5ad95f7bb3f452065fb510dbce039a526eb532ed231b8aed22431f53fbd3783a58b22283297a33f54307f7a083ce91d5954ee17430b3"
			),
			(
				UInt16(0x0005), 3,
				"6a80f66a331bae070e8e230679ad59082437634ce6bedb058833354b0ac36d8786c3eb985b2631df39952e84d82a547ee4fdab4cdb688d9d43029f10d1be56a3"
			),
			(
				UInt16(0x0005), 5,
				"ff257f157204c103b89f93a7eeaeaaf228601e61939e24f2c02ceceb0916db4cc5f4aa75f45867d4e70e441ad51f3b33def4a28f1bb3acd9418b43051dcac6a2"
			),
			(
				UInt16(0x0005), 7,
				"7afbcf86705acb77b878b44bb4b5a3e7433564e227f5de07cb4abca6529f8a774eb1b060605c286e44028db957169745d7b93ac7ad105787bdbe320bdbdf973c"
			),
		])
	func rootKnownAnswer(suite: UInt16, width: Int, expectedHex: String) throws {
		let provider = try Fixture.provider(.init(id: suite))
		let root = try Slim.KeyPackageMerkle.root(
			leafHashes: try Self.leafHashes(width, provider), using: provider)
		#expect(root == Data(hex: expectedHex))
	}

	static func leafHashes(
		_ width: Int, _ provider: any MLS.CipherSuiteProvider
	) throws -> [Data] {
		try (0..<width).map {
			try Slim.Draft01.hashWithLabel(
				provider, label: Slim.Draft01.MerkleLabel.leaf,
				value: Data([UInt8($0)]))
		}
	}

	@Test(
		"a one-leaf batch's root is its leaf hash and its proof has an empty path",
		arguments: Fixture.suites)
	func singleLeafBatch(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		let leaves = try Self.leafHashes(1, provider)
		#expect(
			try Slim.KeyPackageMerkle.root(leafHashes: leaves, using: provider)
				== leaves[0])
		let proof = try Slim.KeyPackageMerkle.proof(
			leafHashes: leaves, index: 0, using: provider)
		#expect(proof == Slim.KeyPackageMerkleProof(leafIndex: 0, treeSize: 1, path: []))
		#expect(
			try Slim.KeyPackageMerkle.reconstructedRoot(
				from: proof, leafHash: leaves[0], using: provider) == leaves[0])
	}

	@Test(
		"every leaf's proof reconstructs the root, widths 1 to 9",
		arguments: Fixture.suites)
	func proofRoundTrip(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		for width in 1...9 {
			let leaves = try Self.leafHashes(width, provider)
			let root = try Slim.KeyPackageMerkle.root(
				leafHashes: leaves, using: provider)
			for index in 0..<width {
				let proof = try Slim.KeyPackageMerkle.proof(
					leafHashes: leaves, index: UInt32(index), using: provider)
				#expect(proof.leafIndex == UInt32(index))
				#expect(proof.treeSize == UInt32(width))
				#expect(
					try Slim.KeyPackageMerkle.reconstructedRoot(
						from: proof, leafHash: leaves[index],
						using: provider) == root,
					"width \(width) index \(index)")
			}
		}
	}

	@Test("promoted nodes consume no path entry")
	func promotionPathLengths() throws {
		let provider = try Fixture.provider(.init(id: 0x0001))
		let leaves = try Self.leafHashes(5, provider)
		func pathLength(_ index: UInt32) throws -> Int {
			try Slim.KeyPackageMerkle.proof(
				leafHashes: leaves, index: index, using: provider
			)
			.path.count
		}
		// Width 5: leaf 4 is promoted twice, then pairs with the left subtree.
		#expect(try pathLength(4) == 1)
		#expect(try pathLength(0) == 3)
		#expect(try pathLength(2) == 3)
	}

	@Test("an empty batch has no root")
	func emptyBatchRejected() throws {
		let provider = try Fixture.provider(.init(id: 0x0001))
		#expect(throws: Slim.KeyPackageMerkleError.emptyBatch) {
			try Slim.KeyPackageMerkle.root(leafHashes: [], using: provider)
		}
	}

	@Test("proof generation refuses an empty batch or an index outside it")
	func proofGenerationRejectsBadInput() throws {
		let provider = try Fixture.provider(.init(id: 0x0001))
		#expect(throws: Slim.KeyPackageMerkleError.emptyBatch) {
			try Slim.KeyPackageMerkle.proof(leafHashes: [], index: 0, using: provider)
		}
		let leaves = try Self.leafHashes(3, provider)
		#expect(throws: Slim.KeyPackageMerkleError.leafIndexOutOfRange) {
			try Slim.KeyPackageMerkle.proof(
				leafHashes: leaves, index: 3, using: provider)
		}
	}

	/// A valid width-3 proof for leaf 0, to damage.
	private func width3Proof() throws -> (
		any MLS.CipherSuiteProvider, [Data], Slim.KeyPackageMerkleProof
	) {
		let provider = try Fixture.provider(.init(id: 0x0001))
		let leaves = try Self.leafHashes(3, provider)
		return (
			provider, leaves,
			try Slim.KeyPackageMerkle.proof(
				leafHashes: leaves, index: 0, using: provider)
		)
	}

	@Test("a proof with tree_size 0 is rejected")
	func zeroTreeSizeRejected() throws {
		let (provider, leaves, _) = try width3Proof()
		let proof = Slim.KeyPackageMerkleProof(leafIndex: 0, treeSize: 0, path: [])
		#expect(throws: Slim.KeyPackageMerkleError.emptyBatch) {
			try Slim.KeyPackageMerkle.reconstructedRoot(
				from: proof, leafHash: leaves[0], using: provider)
		}
	}

	@Test("a proof with leaf_index >= tree_size is rejected")
	func badIndexRejected() throws {
		let (provider, leaves, good) = try width3Proof()
		for index: UInt32 in [3, 4, .max] {
			let proof = Slim.KeyPackageMerkleProof(
				leafIndex: index, treeSize: 3, path: good.path)
			#expect(throws: Slim.KeyPackageMerkleError.leafIndexOutOfRange) {
				try Slim.KeyPackageMerkle.reconstructedRoot(
					from: proof, leafHash: leaves[0], using: provider)
			}
		}
	}

	@Test("a proof claiming the largest tree runs out of path rather than overflowing")
	func maximalTreeSizeHandled() throws {
		let (provider, leaves, _) = try width3Proof()
		let proof = Slim.KeyPackageMerkleProof(
			leafIndex: .max - 1, treeSize: .max, path: [leaves[1]])
		#expect(throws: Slim.KeyPackageMerkleError.pathTooShort) {
			try Slim.KeyPackageMerkle.reconstructedRoot(
				from: proof, leafHash: leaves[0], using: provider)
		}
	}

	@Test("a proof whose path runs out is rejected")
	func shortPathRejected() throws {
		let (provider, leaves, good) = try width3Proof()
		#expect(good.path.count == 2)
		let proof = Slim.KeyPackageMerkleProof(
			leafIndex: 0, treeSize: 3, path: Array(good.path.dropLast()))
		#expect(throws: Slim.KeyPackageMerkleError.pathTooShort) {
			try Slim.KeyPackageMerkle.reconstructedRoot(
				from: proof, leafHash: leaves[0], using: provider)
		}
	}

	@Test("a proof with unconsumed path entries is rejected")
	func leftoverPathEntriesRejected() throws {
		let (provider, leaves, good) = try width3Proof()
		let proof = Slim.KeyPackageMerkleProof(
			leafIndex: 0, treeSize: 3, path: good.path + [good.path[0]])
		#expect(throws: Slim.KeyPackageMerkleError.leftoverPathEntries) {
			try Slim.KeyPackageMerkle.reconstructedRoot(
				from: proof, leafHash: leaves[0], using: provider)
		}
	}

	@Test("a wrong sibling or a wrong leaf changes the reconstructed root")
	func tamperedProofChangesRoot() throws {
		let (provider, leaves, good) = try width3Proof()
		let root = try Slim.KeyPackageMerkle.root(leafHashes: leaves, using: provider)
		for position in good.path.indices {
			var path = good.path
			path[position][path[position].startIndex] ^= 1
			let proof = Slim.KeyPackageMerkleProof(
				leafIndex: 0, treeSize: 3, path: path)
			#expect(
				try Slim.KeyPackageMerkle.reconstructedRoot(
					from: proof, leafHash: leaves[0], using: provider) != root)
		}
		#expect(
			try Slim.KeyPackageMerkle.reconstructedRoot(
				from: good, leafHash: leaves[1], using: provider) != root)
	}
}
