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

/// The tree hash and parent hash cover each parent's slot through its
/// encoding: the commitment, not a key, is what the hashes bind.
@Suite("Commitment slot: hashes")
struct CommitmentSlotHashTests {
	@Test(
		"the tree hash covers a parent slot's encoding in the key position",
		.disabled("contract skeleton"))
	func parentSlotEncodingEntersTreeHash() throws {}

	@Test(
		"a leaf's parent hash covers its direct-path parent's slot encoding",
		.disabled("contract skeleton"))
	func parentSlotEncodingEntersParentHash() throws {}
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
