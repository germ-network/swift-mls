import Foundation
import MLSCodec
import MLSProfileSlim
import Testing

@Suite("SignatureOrRef codec (draft-robert-mls-slim-01 §4)")
struct SignatureOrRefTests {
	typealias Slim = MLS.Slim

	@Test("signature variant encodes 0x01 ‖ opaque<V> signature", .pending)
	func signatureBytes() throws {
		let value = Slim.SignatureOrRef.signature(Slim.Signature(Data([0xAA, 0xBB])))
		#expect(try value.mlsEncoded() == Data([0x01, 0x02, 0xAA, 0xBB]))
		#expect(try Slim.SignatureOrRef(mlsEncoded: value.mlsEncoded()) == value)
		#expect(value.signatureType == .signature)
	}

	@Test("signature_ref variant encodes 0x02 ‖ opaque<V> ref", .pending)
	func signatureRefBytes() throws {
		let value = Slim.SignatureOrRef.signatureRef(Slim.SignatureRef(Data([0xCC])))
		#expect(try value.mlsEncoded() == Data([0x02, 0x01, 0xCC]))
		#expect(try Slim.SignatureOrRef(mlsEncoded: value.mlsEncoded()) == value)
		#expect(value.signatureType == .signatureRef)
	}

	@Test("reserved(0) and unassigned types reject", .pending, arguments: [UInt8(0), 3, 255])
	func unknownTypeRejects(type: UInt8) {
		#expect(throws: MLS.CodecError.unknownEnumValue(UInt64(type))) {
			try Slim.SignatureOrRef(mlsEncoded: [type, 0x00])
		}
	}
}
