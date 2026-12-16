import Foundation
import MLSCodec
import MLSVectorSupport
import Testing

@testable import MLSCrypto

@Suite("HPKEProviderToolkit base-mode key schedule")
struct HpkeToolkitTests {
	@Test("derives key and base_nonce matching the cfrg HPKE base-mode vectors")
	func baseModeKeyScheduleMatchesCfrgVectors() throws {
		// RFC 9180 §5.1 layout; three distinct ids so a kdf/aead swap shows.
		#expect(
			MLS.hpkeSuiteID(kemID: 0x10, kdfID: 1, aeadID: 3)
				== Data("HPKE".utf8) + Data([0, 0x10, 0, 1, 0, 3]))

		let vectors = try VectorFile.load("hpke-base-mode", as: [HpkeVector].self)
		let cases: [(kem: UInt16, suite: MLS.CipherSuite)] = [
			(32, .curve25519Aes128), (16, .p256Aes128),
		]
		for (kem, suite) in cases {
			let provider = try #require(
				SwiftCryptoProvider().cipherSuiteProvider(for: suite))
			let matching = vectors.filter {
				$0.kemID == kem && $0.kdfID == 1 && $0.aeadID == 1
			}
			#expect(!matching.isEmpty, "no (\(kem), 1, 1) vector")
			for vector in matching {
				let (key, baseNonce) = try provider.hpkeBaseModeKeySchedule(
					suiteID: MLS.hpkeSuiteID(
						kemID: vector.kemID, kdfID: vector.kdfID,
						aeadID: vector.aeadID),
					sharedSecret: vector.sharedSecret.bytes,
					info: vector.info.bytes)
				#expect(key == vector.key.bytes, "kem \(kem) key")
				#expect(
					baseNonce == vector.baseNonce.bytes, "kem \(kem) base_nonce"
				)
			}
		}
	}

	@Test(
		"derives key and base_nonce over an ML-KEM shared secret matching hpke-pq, and opens its first message"
	)
	func baseModeKeyScheduleMatchesHpkePqVector() throws {
		let vector = try #require(
			try VectorFile.load("hpke-pq", as: [HpkePqVector].self).first {
				$0.kemID == 66 && $0.kdfID == 2 && $0.aeadID == 2
			})
		let provider = try #require(
			SwiftCryptoProvider().cipherSuiteProvider(for: .p384Aes256))
		let suiteID = MLS.hpkeSuiteID(kemID: 0x42, kdfID: 2, aeadID: 2)
		#expect(suiteID == vector.suiteID.bytes)

		let (key, baseNonce) = try provider.hpkeBaseModeKeySchedule(
			suiteID: suiteID, sharedSecret: vector.sharedSecret.bytes,
			info: vector.info.bytes)
		#expect(key == vector.key.bytes)
		#expect(baseNonce == vector.baseNonce.bytes)

		let first = try #require(vector.encryptions.first)
		#expect(first.nonce.bytes == baseNonce)
		let plaintext = try provider.aeadOpen(
			key: key, nonce: baseNonce, aad: first.aad.bytes,
			ciphertext: first.ciphertext.bytes)
		#expect(plaintext == first.plaintext.bytes)
	}
}
