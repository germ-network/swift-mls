import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSVectorSupport
import Testing

@Suite("secret-tree.json sender_data (mlswg/mls-implementations)")
struct SecretTreeSenderDataTests {
	static let provider = SwiftCryptoProvider()

	static let records = try! VectorFile.load("secret-tree", as: [SecretTreeVector].self)
		.filter { provider.supportedCipherSuites.map(\.id).contains($0.cipherSuite) }

	@Test("each record's sender_data key and nonce match the vector", arguments: records)
	func senderDataMatchesVector(_ record: SecretTreeVector) throws {
		let provider = try #require(
			Self.provider.cipherSuiteProvider(for: .init(id: record.cipherSuite)))
		let (key, nonce) = try MLS.Framing.senderDataKeyNonce(
			provider, secret: record.senderData.senderDataSecret.bytes,
			ciphertextSample: record.senderData.ciphertext.bytes)
		#expect(key == record.senderData.key.bytes)
		#expect(nonce == record.senderData.nonce.bytes)
	}
}
