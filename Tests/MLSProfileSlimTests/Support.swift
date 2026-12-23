import Foundation
import MLSCodec
import MLSCrypto
import Testing

enum Fixture {
	static let crypto = SwiftCryptoProvider()

	/// Suites 0x0001 (SHA-256, Nh = 32), 0x0007 (SHA-384, Nh = 48) and 0x0005
	/// (SHA-512, Nh = 64): three hash output lengths, so nothing can assume a
	/// fixed reference size, and 64-byte hashes need a two-byte `opaque<V>`
	/// length. Also 0x0021 (ML-KEM-768, ML-DSA-65; Nh = 48), whose keys and
	/// signatures are kilobytes long, on the platforms that have it.
	static let suites: [MLS.CipherSuite] = [
		.init(id: 0x0001), .init(id: 0x0007), .init(id: 0x0005),
		.mlkem768Aes256Mldsa65,
	].filter(crypto.supportedCipherSuites.contains)

	static func provider(_ suite: MLS.CipherSuite) throws -> any MLS.CipherSuiteProvider {
		try #require(crypto.cipherSuiteProvider(for: suite))
	}
}

extension Data {
	init(hex: String) {
		var bytes: [UInt8] = []
		var index = hex.startIndex
		while index < hex.endIndex {
			let next = hex.index(index, offsetBy: 2)
			bytes.append(UInt8(hex[index..<next], radix: 16)!)
			index = next
		}
		self.init(bytes)
	}
}
