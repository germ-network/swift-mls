import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import Testing

@Suite("Slim tree and parent hashes (draft-robert-mls-slim-01 §5, §5.2)")
struct SlimTreeHashTests {
	typealias Slim = MLS.Slim
	typealias Tree = MLS.TreeKEM.RatchetTree<Slim.HPKEPublicKeyRef>
	typealias Leaf = MLS.TreeKEM.LeafRecord<Slim.HPKEPublicKeyRef>

	static func ref(_ byte: UInt8) -> Slim.HPKEPublicKeyRef { LeafNodeTests.ref(byte) }

	/// Leaf encodings for key_package, update and commit leaves, and a second
	/// key_package leaf: `LeafNode.mlsEncoded()`, which the tree hashes as is.
	static func leaves() throws -> [Leaf] {
		let sources: [MLS.LeafNodeSource] = [
			LeafNodeTests.keyPackageSource, .update, LeafNodeTests.commitSource,
			LeafNodeTests.keyPackageSource,
		]
		return try sources.map {
			Leaf(
				encryptionKey: ref(0x11), parentHash: nil,
				encoded: try LeafNodeTests.leaf($0).mlsEncoded())
		}
	}

	static func parent(
		_ slot: Slim.HPKEPublicKeyRef, parentHash: Data = Data(),
		unmerged: [MLS.LeafIndex] = []
	) -> MLS.TreeKEM.TreeNode<Slim.HPKEPublicKeyRef> {
		.parent(
			.init(encryptionKey: slot, parentHash: parentHash, unmergedLeaves: unmerged)
		)
	}

	/// Two leaves under one parent. The parent has a non-empty `parent_hash` and
	/// `unmerged_leaves` so the known answer covers every SlimParentNode field.
	static func twoLeafTree(parentSlot: Slim.HPKEPublicKeyRef) throws -> Tree {
		let leaves = try leaves()
		return try Tree(nodes: [
			.leaf(leaves[0]),
			parent(
				parentSlot, parentHash: Data(repeating: 0x5A, count: 32),
				unmerged: [.init(value: 1)]),
			.leaf(leaves[1]),
		])
	}

	/// Four leaves; parent 1 holds 0xA1, the root (node 3) 0xC3, and node 5 is blank.
	static func fourLeafTree() throws -> Tree {
		let leaves = try leaves()
		return try Tree(nodes: [
			.leaf(leaves[0]), parent(ref(0xA1)), .leaf(leaves[1]), parent(ref(0xC3)),
			.leaf(leaves[2]), nil, .leaf(leaves[3]),
		])
	}

	@Test(
		"a node key's slot commitment is its HPKEPublicKeyRef",
		arguments: [
			(
				UInt16(0x0001),
				"6b6675086f72bac17a9a5015cf67a091a1072c708d7aceb133e1c23d6d575933"
			),
			(
				UInt16(0x0007),
				"34e3709a3581d3f4b8b5949ea4168c769f2aa3de4cafa57671d8f7bc22ac611cdd2f98e85743ef3d1daf0ec2a762fa2e"
			),
			(
				UInt16(0x0005),
				"3bee999720566bbaf32cc73c934944521d302dc7d442e98067a007bc8bdeaf2638123ec864bd61dc84d78b059ac2e6fce5dd5c89e74651c6fd95ec6109e43a1a"
			),
		])
	func commitmentIsHPKEPublicKeyRef(suite: UInt16, expectedHex: String) throws {
		let provider = try Fixture.provider(.init(id: suite))
		let key = MLS.HpkePublicKey(Data(repeating: 0x07, count: 32))
		let slot = try Slim.HPKEPublicKeyRef.commitment(to: key, provider)
		#expect(slot == (try Slim.HPKEPublicKeyRef.compute(for: key, using: provider)))
		#expect(slot.value == Data(hex: expectedHex))
	}

	@Test(
		"tree hash over slim leaf encodings and SlimParentNode, known answer",
		arguments: [
			(
				UInt16(0x0001),
				"95708c716e098bacce5d678c26aa4c23078b99851d2bfd40550870495fb23f53"
			),
			(
				UInt16(0x0007),
				"d16bd1a2e2ee8d73de8481060b4ea0b8b6ddffd845948ceeeb06d869f9d417488329c8ae729560eeba73f8c7fe49ab29"
			),
			(
				UInt16(0x0005),
				"9d90166f6951ed6c658dae3f232dd2a74b1c17a92ae2606365d59501da2aec1d6f1d1c1fe9426d43e883e5c1ccd0673eb3affdb23cdf280560dda4c1cd801bca"
			),
		])
	func treeHashKnownAnswer(suite: UInt16, expectedHex: String) throws {
		let provider = try Fixture.provider(.init(id: suite))
		let tree = try Self.twoLeafTree(parentSlot: Self.ref(0xA1))
		#expect(try tree.treeHash(provider) == Data(hex: expectedHex))
	}

	@Test(
		"parent hash over SlimParentHashInput, known answer",
		arguments: [
			(
				UInt16(0x0001),
				"c11a271ddcff9c8be0758a4c23a126c4e711e88dff933ed6448c1c16303b5d3e"
			),
			(
				UInt16(0x0007),
				"1d84ca95ca154c92d27b2e08fc6db41b7f6f81ea8fb2f03bfb39f9404f5b426bea6eb6596e131656a4f44dde7776175f"
			),
			(
				UInt16(0x0005),
				"24e6384d58d4300801f0e168a55fe32e8f1f721f67c0060fc96871fe87b2f6ce444dbd04384ab03dd1af6eaea62c1395f500b60ea4426bd9751b2547a1d707c2"
			),
		])
	func parentHashKnownAnswer(suite: UInt16, expectedHex: String) throws {
		let provider = try Fixture.provider(.init(id: suite))
		var tree = try Self.fourLeafTree()
		#expect(
			try tree.parentHashForLeaf(.init(value: 0), provider)
				== Data(hex: expectedHex))
	}

	@Test(
		"a slim tree's parent-hash chain validates, and a changed key ref breaks it",
		arguments: Fixture.suites)
	func parentHashChainValidates(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		var committer = try Self.fourLeafTree()
		let leafParentHash = try committer.parentHashForLeaf(.init(value: 0), provider)
		let leaves = try Self.leaves()
		try committer.setLeaf(
			.init(value: 0),
			to: Leaf(
				encryptionKey: leaves[0].encryptionKey, parentHash: leafParentHash,
				encoded: leaves[0].encoded))
		try committer.validateParentHashChain(provider)

		// The same tree with parent 1 committing to another key: the leaf's
		// parent_hash no longer matches, so parents 1 and 3 go uncovered.
		var altered = committer
		var parentOne = try #require(altered.parent(at: 1))
		parentOne.encryptionKey = Self.ref(0xB2)
		try altered.setParent(1, to: parentOne)
		#expect(throws: MLS.TreeKEM.TreeError.parentHashMismatch) {
			try altered.validateParentHashChain(provider)
		}
	}

	@Test(
		"swapping a node's key ref changes the tree hash",
		arguments: Fixture.suites)
	func treeHashCoversKeyRefs(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		let first = try Self.twoLeafTree(parentSlot: Self.ref(0xA1)).treeHash(provider)
		let second = try Self.twoLeafTree(parentSlot: Self.ref(0xB2)).treeHash(provider)
		#expect(first != second)
	}
}
