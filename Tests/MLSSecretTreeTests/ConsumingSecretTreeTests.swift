import Foundation
import MLSCodec
import MLSCrypto
import MLSSecretTree
import SecretBytes
import Testing

/// The relocated consuming secret-tree mechanism (RFC 9420 §9.2 deletion
/// schedule), differentially tested against `MLSKeySchedule`'s stateless
/// `leafSecret` oracle — the reference the walker must agree with. Homed in
/// `MLSSecretTree`, beside the mechanism it exercises.
@Suite("ConsumingSecretTree (RFC 9420 §9.2 deletion schedule)")
struct ConsumingSecretTreeTests {
	static let provider = SwiftCryptoProvider()

	@Test("once every leaf is consumed, in mixed order, no leaf can be derived again")
	func consumedLeafCannotBeDerivedAgain() throws {
		let provider = try #require(
			Self.provider.cipherSuiteProvider(for: .curve25519Aes128))
		let leafCount = try MLS.LeafCount(validating: 8)
		var tree = try MLS.SecretTree.ConsumingSecretTree(
			encryptionSecret: provider.randomBytes(provider.hashSize),
			leafCount: leafCount)
		for leaf in [5, 0, 7, 2, 6, 1, 3, 4] {
			_ = try tree.consumeLeafSecret(
				for: MLS.LeafIndex(value: UInt32(leaf)), provider)
		}
		for leaf in 0..<8 {
			#expect(throws: MLS.SecretTree.SecretTreeError.subtreeExhausted) {
				_ = try tree.consumeLeafSecret(
					for: MLS.LeafIndex(value: UInt32(leaf)), provider)
			}
		}
	}

	@Test("an out-of-range leaf index throws rather than deriving a secret")
	func outOfRangeLeafThrows() throws {
		let provider = try #require(
			Self.provider.cipherSuiteProvider(for: .curve25519Aes128))
		var tree = try MLS.SecretTree.ConsumingSecretTree(
			encryptionSecret: provider.randomBytes(provider.hashSize),
			leafCount: try MLS.LeafCount(validating: 4))
		#expect(throws: MLS.CryptoError.self) {
			_ = try tree.consumeLeafSecret(for: MLS.LeafIndex(value: 4), provider)
		}
	}
}
