import Foundation
import MLSCodec
import MLSCrypto
import MLSKeySchedule
import MLSSecretTree
import MLSVectorSupport
import SecretBytes
import Testing

@Suite("secret-tree.json against ConsumingSecretTree (mlswg/mls-implementations)")
struct ConsumingSecretTreeVectorTests {
	static let provider = SwiftCryptoProvider()

	static let records = try! VectorFile.load("secret-tree", as: [SecretTreeVector].self)
		.filter { provider.supportedCipherSuites.map(\.id).contains($0.cipherSuite) }

	enum ConsumeOrder: CaseIterable, Sendable {
		case ascending, descending, interiorFirst
	}

	@Test(
		"consuming every leaf once, ascending, descending or interior-first, reaches the vector's handshake/application keys and nonces",
		arguments: records, ConsumeOrder.allCases)
	func consumingTreeMatchesVector(
		_ record: SecretTreeVector, order: ConsumeOrder
	) throws {
		let provider = try #require(
			Self.provider.cipherSuiteProvider(for: .init(id: record.cipherSuite)))
		let leafCount = try MLS.LeafCount(validating: UInt32(record.leaves.count))
		var tree = try MLS.SecretTree.ConsumingSecretTree(
			encryptionSecret: record.encryptionSecret.bytes, leafCount: leafCount)

		for leaf in Self.consumptionOrder(order, leafCount: record.leaves.count) {
			let leafSecret = try tree.consumeLeafSecret(
				for: MLS.LeafIndex(value: UInt32(leaf)), provider)
			let handshakeBase = try MLS.KeySchedule.handshakeRatchetSecret(
				provider, leafSecret: leafSecret)
			let applicationBase = try MLS.KeySchedule.applicationRatchetSecret(
				provider, leafSecret: leafSecret)

			for entry in record.leaves[leaf] {
				let (hKey, hNonce) = try Self.ratchetToGeneration(
					provider, from: handshakeBase, generation: entry.generation)
				#expect(
					hKey == entry.handshakeKey.bytes,
					"leaf \(leaf) handshake key")
				#expect(
					hNonce == entry.handshakeNonce.bytes,
					"leaf \(leaf) handshake nonce")

				let (aKey, aNonce) = try Self.ratchetToGeneration(
					provider, from: applicationBase,
					generation: entry.generation)
				#expect(
					aKey == entry.applicationKey.bytes,
					"leaf \(leaf) application key")
				#expect(
					aNonce == entry.applicationNonce.bytes,
					"leaf \(leaf) application nonce")
			}
		}
	}

	static func consumptionOrder(_ order: ConsumeOrder, leafCount n: Int) -> [Int] {
		switch order {
		case .ascending:
			return Array(0..<n)
		case .descending:
			return Array((0..<n).reversed())
		case .interiorFirst:
			let start = (n / 2 + 1) % n
			return (0..<n).map { (start + $0) % n }
		}
	}

	static func ratchetToGeneration(
		_ provider: any MLS.CipherSuiteProvider, from baseSecret: SecretBytes,
		generation: UInt32
	) throws -> (key: Data, nonce: Data) {
		var secret = baseSecret
		for g in 0...generation {
			let step = try MLS.KeySchedule.ratchetStep(
				provider, secret: secret, generation: g)
			if g == generation { return (step.key, step.nonce) }
			secret = step.nextSecret
		}
		fatalError("unreachable: the range above always includes `generation`")
	}
}
