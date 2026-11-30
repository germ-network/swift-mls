import Foundation
import MLSCodec
import MLSCrypto
import MLSTreeMath
import SecretBytes
import Testing

@testable import MLSTreeKEM

/// A test-only slot that commits to a key by hashing it, so these tests
/// exercise a tree that holds no sealable key without linking any profile.
/// Its encoding pins nothing about any draft's reference format.
struct HashOfKeySlot: MLS.TreeKEM.NodeKeySlot {
	let digest: Data

	init(digest: Data) { self.digest = digest }

	static func commitment(
		to key: MLS.HpkePublicKey, _ provider: any MLS.CipherSuiteProvider
	) throws -> HashOfKeySlot {
		HashOfKeySlot(
			digest: try MLS.refHash(
				provider, label: "test slot", value: key.mlsEncoded()))
	}

	func encode(to writer: inout MLS.Writer) throws { try writer.writeOpaque(digest) }

	init(from reader: inout MLS.Reader) throws { digest = Data(try reader.readOpaque()) }
}

private func slot(_ tag: UInt8) -> HashOfKeySlot {
	HashOfKeySlot(digest: Data(repeating: tag, count: 32))
}

private func slotLeaf(_ tag: UInt8) -> MLS.TreeKEM.LeafRecord<HashOfKeySlot> {
	.init(encryptionKey: slot(tag), parentHash: nil, encoded: Data([tag, tag]))
}

private func slotParent(
	_ s: HashOfKeySlot
) -> MLS.TreeKEM.ParentNode<HashOfKeySlot> {
	.init(encryptionKey: s, parentHash: Data(), unmergedLeaves: [])
}

/// Four leaves under parents 1 (leaves 0, 1) and 3 (the root).
private func fourLeafTree(
	parent1: HashOfKeySlot, parent3: HashOfKeySlot
) throws -> MLS.TreeKEM.RatchetTree<HashOfKeySlot> {
	try .init(
		nodes: [
			.leaf(slotLeaf(1)), .parent(slotParent(parent1)), .leaf(slotLeaf(2)),
			.parent(slotParent(parent3)), .leaf(slotLeaf(3)), nil, .leaf(slotLeaf(4)),
		])
}

private let suite1 = SwiftCryptoProvider().cipherSuiteProvider(for: .init(id: 1))!

/// The tree hash and parent hash cover each parent's slot through its
/// encoding: the commitment, not a key, is what the hashes bind.
@Suite("Commitment slot: hashes")
struct CommitmentSlotHashTests {
	@Test("the tree hash covers a parent slot's encoding in the key position")
	func parentSlotEncodingEntersTreeHash() throws {
		let provider = suite1
		// Two leaves under one parent: TreeHashInput is
		// `uint8 node_type; optional<ParentNode>; left_hash<V>; right_hash<V>`.
		func leafHash(_ index: UInt32, _ tag: UInt8) throws -> Data {
			var w = MLS.Writer()
			w.writeUInt8(1)
			try MLS.LeafIndex(value: index).encode(to: &w)
			w.writeUInt8(1)
			w.writeBytes(Data([tag, tag]))
			return try provider.hash(Data(w.bytes))
		}
		func expected(_ parentSlot: HashOfKeySlot) throws -> Data {
			var w = MLS.Writer()
			w.writeUInt8(2)
			w.writeUInt8(1)
			try parentSlot.encode(to: &w)
			try w.writeOpaque(Data())
			try w.writeOpaque(Data())
			try w.writeOpaque(try leafHash(0, 1))
			try w.writeOpaque(try leafHash(1, 2))
			return try provider.hash(Data(w.bytes))
		}
		func tree(_ parentSlot: HashOfKeySlot) throws
			-> MLS.TreeKEM.RatchetTree<HashOfKeySlot>
		{
			try .init(nodes: [
				.leaf(slotLeaf(1)), .parent(slotParent(parentSlot)),
				.leaf(slotLeaf(2)),
			])
		}

		let a = try tree(slot(0xA1)).treeHash(provider)
		let b = try tree(slot(0xB2)).treeHash(provider)
		#expect(a == (try expected(slot(0xA1))))
		#expect(b == (try expected(slot(0xB2))))
		#expect(a != b)
	}

	@Test("a leaf's parent hash covers its direct-path parent's slot encoding")
	func parentSlotEncodingEntersParentHash() throws {
		let provider = suite1
		// ParentHashInput is `encryption_key; parent_hash<V>;
		// original_sibling_tree_hash<V>`, chained root-down along leaf 0's
		// direct path (parents 3, then 1).
		func expected(parent1: HashOfKeySlot, parent3: HashOfKeySlot) throws -> Data {
			let tree = try fourLeafTree(parent1: parent1, parent3: parent3)
			func input(_ s: HashOfKeySlot, _ parentHash: Data, _ sibling: Data) throws
				-> Data
			{
				var w = MLS.Writer()
				try s.encode(to: &w)
				try w.writeOpaque(parentHash)
				try w.writeOpaque(sibling)
				return try provider.hash(Data(w.bytes))
			}
			let atRoot = try input(parent3, Data(), try tree.treeHash(at: 5, provider))
			return try input(parent1, atRoot, try tree.treeHash(at: 2, provider))
		}

		var results: [Data] = []
		for parent1 in [slot(0xA1), slot(0xB2)] {
			var tree = try fourLeafTree(parent1: parent1, parent3: slot(0xC3))
			let actual = try tree.parentHashForLeaf(.init(value: 0), provider)
			#expect(actual == (try expected(parent1: parent1, parent3: slot(0xC3))))
			results.append(actual)
		}
		#expect(results[0] != results[1])
	}
}

/// On suite 0x0001 an X25519 key and a SHA-256 commitment are both 32
/// bytes, so a commitment mistaken for a key could seal without error.
/// Sealing therefore takes a key only from the caller's lookup, and only
/// after the key's commitment equals the recipient's slot.
@Suite("Commitment slot: sealing resolves keys by verified lookup")
struct CommitmentSlotSealTests {
	@Test(
		"an unresolved copath leaf throws unresolvedEncryptionKeys and seals nothing",
		.disabled("contract skeleton"))
	func unresolvedCopathLeafThrowsAndNeverSeals() throws {}

	@Test(
		"a lookup returning another member's real key throws unresolved and seals nothing",
		.disabled("contract skeleton"))
	func lookupReturningAnotherMembersKeyThrowsUnresolvedAndNeverSeals() throws {}

	@Test(
		"unresolvedEncryptionKeys lists every missing node in one error",
		.disabled("contract skeleton"))
	func unresolvedListsEveryMissingNodeAtOnce() throws {}

	@Test(
		"with every key resolved, sealing succeeds and each recipient decaps",
		.disabled("contract skeleton"))
	func resolvedLookupSealsAndRecipientDecaps() throws {}

	@Test(
		"with the RFC 9420 identity slot, each seal goes to the tree's own key, in resolution order",
		.disabled("contract skeleton"))
	func rfcIdentitySlotSealsToTreeKeysInResolutionOrder() throws {}
}

/// A member with only basic-processing state holds commitments, not keys,
/// and may be delivered only the one ciphertext it decrypts.
@Suite("Commitment slot: partial trees and single-ciphertext decap")
struct CommitmentSlotPartialTreeTests {
	@Test(
		"a commitment-only tree passes the tree hash and parent-hash chain after encap and apply",
		.disabled("contract skeleton"))
	func refOnlyPartialTreeValidatesTreeHashAndParentHashChain() throws {}

	@Test(
		"decap succeeds given only the one needed ciphertext and no path public keys",
		.disabled("contract skeleton"))
	func decapWithOneCiphertextAndNoPathPublicKeys() throws {}

	@Test(
		"a missing needed ciphertext throws unresolvedPathSecretCiphertext",
		.disabled("contract skeleton"))
	func missingNeededCiphertextThrowsUnresolved() throws {}
}

/// A key derived from a path secret is accepted only when its commitment
/// equals the slot it is checked against.
@Suite("Commitment slot: derived keys are checked against slots")
struct CommitmentSlotDerivedKeyTests {
	private func twoLeafTree() throws -> (
		tree: MLS.TreeKEM.RatchetTree<HashOfKeySlot>, receiverSecret: MLS.HpkeSecretKey,
		receiverPublic: MLS.HpkePublicKey
	) {
		let (_, senderKey) = try suite1.hpkeGenerateKeyPair()
		let (receiverSecret, receiverPublic) = try suite1.hpkeGenerateKeyPair()
		func leaf(_ key: MLS.HpkePublicKey, _ tag: UInt8)
			throws -> MLS.TreeKEM.LeafRecord<HashOfKeySlot>
		{
			.init(
				encryptionKey: try .commitment(to: key, suite1), parentHash: nil,
				encoded: Data([tag]))
		}
		let tree = try MLS.TreeKEM.RatchetTree<HashOfKeySlot>(
			nodes: [.leaf(leaf(senderKey, 0)), nil, .leaf(leaf(receiverPublic, 1))])
		return (tree, receiverSecret, receiverPublic)
	}

	@Test("decap accepts a slot that commits to the derived key and rejects any other")
	func decapChecksDerivedKeyAgainstWireSlot() throws {
		let (tree, receiverSecret, receiverPublic) = try twoLeafTree()
		let pathSecret = try SecretBytes(bytes: Data(repeating: 0x42, count: 32))
		let derived = try MLS.TreeKEM.nodeKeyPair(suite1, pathSecret: pathSecret).publicKey
		let context = Data([7])
		let (enc, ciphertext) = try MLS.encryptWithLabel(
			suite1, publicKey: receiverPublic, label: "UpdatePathNode",
			context: context,
			plaintext: pathSecret.withUnsafeBytes { Data($0) })
		let sealed = MLS.HpkeCiphertext(kemOutput: enc, ciphertext: ciphertext)

		func decap(slot: HashOfKeySlot) throws {
			let node = MLS.TreeKEM.PathNode<HashOfKeySlot>(
				encryptionKey: slot, encryptedPathSecrets: [sealed])
			_ = try tree.decapCommitPath(
				heldSecretKeys: [2: receiverSecret], sender: .init(value: 0),
				pathNodes: [node], groupContext: context, suite1)
		}
		try decap(slot: try .commitment(to: derived, suite1))
		#expect(throws: MLS.TreeKEM.TreeError.publicKeyMismatch) {
			try decap(slot: slot(0x99))
		}
	}

	@Test("installing path secrets accepts the committed key and rejects any other secret")
	func installChecksDerivedKeyAgainstTreeSlot() throws {
		var tree = try twoLeafTree().tree
		let pathSecret = try SecretBytes(bytes: Data(repeating: 0x42, count: 32))
		_ = try tree.beginCommitPath(
			sender: .init(value: 0), firstPathSecret: pathSecret, suite1)

		let installed = try tree.installPathSecrets(
			forLeaf: .init(value: 1), from: .init(value: 0), pathSecret: pathSecret,
			suite1)
		#expect(installed.map(\.node) == [1])
		let other = try SecretBytes(bytes: Data(repeating: 0x43, count: 32))
		#expect(throws: MLS.TreeKEM.TreeError.publicKeyMismatch) {
			_ = try tree.installPathSecrets(
				forLeaf: .init(value: 1), from: .init(value: 0), pathSecret: other,
				suite1)
		}
	}
}
