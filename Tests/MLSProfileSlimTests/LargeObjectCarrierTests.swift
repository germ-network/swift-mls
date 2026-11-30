import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import Testing

@Suite("LargeObjectCarrier codec (draft-robert-mls-slim-01 §6.1)")
struct LargeObjectCarrierTests {
	typealias Slim = MLS.Slim

	@Test("empty carrier is five empty vectors", .pending)
	func emptyBytes() throws {
		#expect(try Slim.LargeObjectCarrier().mlsEncoded() == Data([0, 0, 0, 0, 0]))
	}

	@Test("fields encode in -01 §6.1 order as <V> vectors", .pending)
	func populatedBytes() throws {
		let carrier = Slim.LargeObjectCarrier(
			hpkePublicKeys: [MLS.HpkePublicKey(Data([0x11]))],
			signaturePublicKeys: [MLS.SignaturePublicKey(Data([0x22]))],
			credentials: [
				MLS.Credential.basic(identity: Data([0x33]))
			],
			hpkeCiphertexts: [
				MLS.HpkeCiphertext(kemOutput: Data([0x44]), ciphertext: Data())
			],
			signatures: [Slim.Signature(Data([0x55]))])
		let expected: [UInt8] = [
			0x02, 0x01, 0x11,
			0x02, 0x01, 0x22,
			0x04, 0x00, 0x01, 0x01, 0x33,
			0x03, 0x01, 0x44, 0x00,
			0x02, 0x01, 0x55,
		]
		#expect(try carrier.mlsEncoded() == Data(expected))
		#expect(try Slim.LargeObjectCarrier(mlsEncoded: expected) == carrier)
	}

	/// The DS may reorder and substitute entries, so the codec imposes no
	/// order or uniqueness.
	@Test("duplicates and any order decode unchanged", .pending)
	func noOrderOrUniqueness() throws {
		let carrier = Slim.LargeObjectCarrier(
			hpkePublicKeys: [
				MLS.HpkePublicKey(Data([0x02])), MLS.HpkePublicKey(Data([0x01])),
				MLS.HpkePublicKey(Data([0x02])),
			])
		#expect(try Slim.LargeObjectCarrier(mlsEncoded: carrier.mlsEncoded()) == carrier)
	}
}
