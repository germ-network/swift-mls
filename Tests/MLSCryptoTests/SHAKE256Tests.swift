import Crypto
import Foundation
import Testing

@testable import MLSCrypto

@Suite("SHAKE256 (FIPS 202)")
struct SHAKE256Tests {
	private static func pattern(_ count: Int) -> Data {
		Data((0..<count).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ 7) })
	}

	private static func hex(_ data: Data) -> String {
		data.map { byte in
			let digits = Array("0123456789abcdef")
			return String(digits[Int(byte >> 4)]) + String(digits[Int(byte & 0x0F)])
		}.joined()
	}

	private static func sha256Hex(_ data: Data) -> String {
		hex(Data(SHA256.hash(data: data)))
	}

	@Test("matches known answers for inputs and outputs straddling the 136-byte rate")
	func matchesKnownAnswersAcrossRateBoundaries() throws {
		// Expected values come from Python's `hashlib.shake_256` (run with
		// `python3 -I`), on the input pattern byte[i] = (31·i + 7) mod 256.
		// Each is the SHA-256 of the SHAKE256 output, to keep long outputs short.
		#expect(
			Self.hex(shake256(Data(), outputByteCount: 32))
				== "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
		)

		let byInputLength: [(Int, String)] = [
			(0, "9e04f0752b264c18b0f420ef37b7fd4ad8362f9d357a9ba4fadacf993eb81d3d"),
			(1, "d295f22d81626341d11987508cad4e5e22faf052cd1d86546eb535580d06d076"),
			(135, "53019384a276d49bb506958d3e7c3f2e37ed00b7f22b8c68ac9b44c12acc3f19"),
			(136, "538f36ce7c9f998dbb8496ab8fbf31835e5d9fccad09a6c893e9ba618d2b8e76"),
			(137, "30a20176da5a50891fb75e1528b36836e228973e0214fc33e606ee8f35166b94"),
			(272, "2fe9350e73d88037622bb6d82708c2aa84eeaec32c03fb02b59a25a47b7b776c"),
			(1100, "7a671882ffada6dc9fcabae5b9f00fd551dfb153960da63f2e9a69c1922bc3b5"),
		]
		for (inputCount, expected) in byInputLength {
			let output = shake256(Self.pattern(inputCount), outputByteCount: 32)
			#expect(Self.sha256Hex(output) == expected, "input length \(inputCount)")
		}

		let byOutputLength: [(Int, String)] = [
			(1, "83891d7fe85c33e52c8b4e5814c92fb6a3b9467299200538a6babaa8b452d879"),
			(135, "9a722bfe01b32741bb8ecb33e5c5664f00e6fa9d92ef1ce727f884e520e3b4d4"),
			(136, "14623864ecb0f5498d1f9e8894afb4f82d9e2ea9cb0e0b0dd8f35decf4c00685"),
			(137, "ca93406478bf734e12cd5bbcfb0c1a30cf7ac92c67f1076c581234ffdb0ea287"),
			(272, "7ca116187b696f10e860f9532fe1e538063af24395b7ed541b27510789a6df87"),
			(1100, "59e5254b82c9fd8ef448669f543a51272aabd068503388132b4f8b4e46e7b66b"),
		]
		for (outputCount, expected) in byOutputLength {
			let output = shake256(Self.pattern(32), outputByteCount: outputCount)
			#expect(output.count == outputCount)
			#expect(Self.sha256Hex(output) == expected, "output length \(outputCount)")
		}

		#expect(shake256(Self.pattern(5), outputByteCount: 0).isEmpty)
	}
}
