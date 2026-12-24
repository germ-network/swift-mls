import Foundation

/// SHAKE256 (FIPS 202), the XOF draft-ietf-hpke-pq-05 §3 uses for ML-KEM
/// `DeriveKeyPair`. Neither CryptoKit nor swift-crypto exposes SHAKE, so this
/// is a minimal Keccak-f[1600] sponge. Not constant-time with respect to the
/// message length, which is public here.
func shake256(_ message: Data, outputByteCount: Int) -> Data {
	precondition(outputByteCount >= 0)
	let rate = 136
	var state = [UInt64](repeating: 0, count: 25)

	func absorbBlock(_ block: UnsafeBufferPointer<UInt8>) {
		for lane in 0..<(rate / 8) {
			var word: UInt64 = 0
			for byte in 0..<8 {
				word |= UInt64(block[lane * 8 + byte]) << (8 * UInt64(byte))
			}
			state[lane] ^= word
		}
		keccakF1600(&state)
	}

	// Multi-rate padding with the SHAKE domain bits: 0x1F, zeros, 0x80.
	var padded = [UInt8](message)
	padded.append(0x1F)
	while padded.count % rate != 0 { padded.append(0) }
	padded[padded.count - 1] |= 0x80
	padded.withUnsafeBufferPointer { buffer in
		for offset in stride(from: 0, to: buffer.count, by: rate) {
			absorbBlock(UnsafeBufferPointer(rebasing: buffer[offset..<offset + rate]))
		}
	}

	var output = Data(capacity: outputByteCount)
	while true {
		for lane in 0..<(rate / 8) {
			for byte in 0..<8 where output.count < outputByteCount {
				output.append(
					UInt8(truncatingIfNeeded: state[lane] >> (8 * UInt64(byte)))
				)
			}
		}
		if output.count >= outputByteCount { return output }
		keccakF1600(&state)
	}
}

private let roundConstants: [UInt64] = [
	0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808A,
	0x8000_0000_8000_8000, 0x0000_0000_0000_808B, 0x0000_0000_8000_0001,
	0x8000_0000_8000_8081, 0x8000_0000_0000_8009, 0x0000_0000_0000_008A,
	0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000A,
	0x0000_0000_8000_808B, 0x8000_0000_0000_008B, 0x8000_0000_0000_8089,
	0x8000_0000_0000_8003, 0x8000_0000_0000_8002, 0x8000_0000_0000_0080,
	0x0000_0000_0000_800A, 0x8000_0000_8000_000A, 0x8000_0000_8000_8081,
	0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
]

/// ρ rotation offsets, indexed by lane `x + 5y`.
private let rotationOffsets: [UInt64] = [
	0, 1, 62, 28, 27,
	36, 44, 6, 55, 20,
	3, 10, 43, 25, 39,
	41, 45, 15, 21, 8,
	18, 2, 61, 56, 14,
]

private func rotateLeft(_ value: UInt64, _ count: UInt64) -> UInt64 {
	(value << count) | (value >> (64 - count))
}

/// The Keccak-f[1600] permutation, 24 rounds, on lanes indexed `x + 5y`.
private func keccakF1600(_ a: inout [UInt64]) {
	var c = [UInt64](repeating: 0, count: 5)
	var b = [UInt64](repeating: 0, count: 25)
	for round in 0..<24 {
		// θ
		for x in 0..<5 { c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] }
		for x in 0..<5 {
			let d = c[(x + 4) % 5] ^ rotateLeft(c[(x + 1) % 5], 1)
			for y in 0..<5 { a[x + 5 * y] ^= d }
		}
		// ρ and π
		for x in 0..<5 {
			for y in 0..<5 {
				b[y + 5 * ((2 * x + 3 * y) % 5)] = rotateLeft(
					a[x + 5 * y], rotationOffsets[x + 5 * y])
			}
		}
		// χ
		for y in 0..<5 {
			for x in 0..<5 {
				a[x + 5 * y] =
					b[x + 5 * y]
					^ (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y])
			}
		}
		// ι
		a[0] ^= roundConstants[round]
	}
}
