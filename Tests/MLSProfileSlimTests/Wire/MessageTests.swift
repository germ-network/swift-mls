import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSProfileSlim
import MLSTreeMath
import MLSVocabulary
import Testing

@Suite("Slim MLSMessage (draft-robert-mls-slim-01 §11)")
struct MessageTests {
	typealias Slim = MLS.Slim

	@Test("a message starts with mls10 then the slim wire format")
	func headerKnownAnswer() throws {
		let giMsg = Slim.Message.groupInfo(Fixture.clearGroupInfo)
		let expectedGI = Data([0x00, 0x01, 0x00, 0x09]) + Fixture.clearGroupInfoBytes
		#expect(try giMsg.mlsEncoded() == expectedGI)
		#expect(try Slim.Message(mlsEncoded: expectedGI) == giMsg)

		let privMsg = Slim.Message.privateMessage(
			MLS.PrivateMessage(
				groupID: Data([0xAA]),
				epoch: 1,
				contentType: .application,
				authenticatedData: Data(),
				encryptedSenderData: Data([0x11]),
				ciphertext: Data([0x22, 0x33])))
		let expectedPriv = Data([
			0x00, 0x01, 0x00, 0x0B,
			0x01, 0xAA, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
			0x01, 0x00, 0x01, 0x11, 0x02, 0x22, 0x33,
		])
		#expect(try privMsg.mlsEncoded() == expectedPriv)
		#expect(try Slim.Message(mlsEncoded: expectedPriv) == privMsg)
	}

	@Test("welcome, group info, public and private message round-trip")
	func leaflessWireFormatsRoundTrip() throws {
		let welcome = Slim.Welcome(
			cipherSuite: .init(id: 0x0001),
			secrets: [
				Slim.EncryptedGroupSecrets(
					recipient: .keyPackageRef(
						Slim.KeyPackageRef(Data(repeating: 0xAA, count: 32))
					),
					encryptedGroupSecrets: MLS.HpkeCiphertext(
						kemOutput: Data([0x11]), ciphertext: Data([0x22])))
			],
			groupInfo: .plaintext(Fixture.clearGroupInfo))
		let publicMsg = Slim.PublicMessage(
			content: Slim.FramedContent(
				groupID: Data([0xAA]), epoch: 1,
				sender: .member(MLS.LeafIndex(value: 0)),
				authenticatedData: Data(),
				content: .proposal(.remove(MLS.LeafIndex(value: 1)))),
			auth: Slim.FramedContentAuthData(
				signature: .signatureRef(Slim.SignatureRef(Data([0x33, 0x44]))),
				confirmationTag: nil),
			membershipTag: MLS.MembershipTag(Data([0x55, 0x66])))
		let privateMsg = MLS.PrivateMessage(
			groupID: Data([0xAA]), epoch: 2, contentType: .commit,
			authenticatedData: Data([0x77]),
			encryptedSenderData: Data([0x88]),
			ciphertext: Data([0x99]))

		let cases: [(Slim.Message, MLS.WireFormat)] = [
			(.welcome(welcome), Slim.Draft01.WireFormat.welcome),
			(.groupInfo(Fixture.clearGroupInfo), Slim.Draft01.WireFormat.groupInfo),
			(.publicMessage(publicMsg), Slim.Draft01.WireFormat.publicMessage),
			(.privateMessage(privateMsg), Slim.Draft01.WireFormat.privateMessage),
		]
		for (msg, expectedWF) in cases {
			#expect(msg.wireFormat == expectedWF)
			let bytes = try msg.mlsEncoded()
			let decoded = try Slim.Message(mlsEncoded: bytes)
			#expect(decoded == msg)
			#expect(try decoded.mlsEncoded() == bytes)
		}
	}

	@Test("a slim key package message round-trips", arguments: Fixture.suites)
	func keyPackageWireFormatRoundTrips(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		let nh = try provider.hash(Data()).count
		let kp = try Fixture.keyPackage(suite: suite, nh: nh)
		let msg = Slim.Message.keyPackage(kp)
		#expect(msg.wireFormat == Slim.Draft01.WireFormat.keyPackage)
		let bytes = try msg.mlsEncoded()
		let decoded = try Slim.Message(mlsEncoded: bytes)
		#expect(decoded == msg)
		#expect(try decoded.mlsEncoded() == bytes)

		let badVersion = MLS.ProtocolVersion(id: 2)
		var badKP = kp
		badKP.outerKeyPackage.version = badVersion
		#expect(throws: MLS.WireError.unsupportedProtocolVersion(badVersion)) {
			_ = try Slim.Message.keyPackage(badKP).mlsEncoded()
		}
		var rawWriter = MLS.Writer()
		try rawWriter.encode(MLS.ProtocolVersion.mls10)
		try rawWriter.encode(Slim.Draft01.WireFormat.keyPackage)
		try rawWriter.encode(badKP)
		#expect(throws: MLS.WireError.unsupportedProtocolVersion(badVersion)) {
			_ = try Slim.Message(mlsEncoded: rawWriter.data)
		}
	}

	@Test("every RFC 9420 wire format is rejected", arguments: [UInt16(1), 2, 3, 4, 5])
	func rfc9420WireFormatsRejected(wireFormat: UInt16) throws {
		let bytes = Data([
			0x00, 0x01, UInt8(wireFormat >> 8), UInt8(wireFormat & 0xFF), 0x00,
		])
		#expect(throws: MLS.WireError.unknownWireFormat(MLS.WireFormat(id: wireFormat))) {
			_ = try Slim.Message(mlsEncoded: bytes)
		}
	}

	@Test("an unknown wire format is rejected")
	func unknownWireFormatRejected() throws {
		for raw: UInt16 in [0x0000, 0x0006, 0x000C, 0xFFFF] {
			let bytes = Data([0x00, 0x01, UInt8(raw >> 8), UInt8(raw & 0xFF), 0x00])
			#expect(throws: MLS.WireError.unknownWireFormat(MLS.WireFormat(id: raw))) {
				_ = try Slim.Message(mlsEncoded: bytes)
			}
		}
	}

	@Test("a protocol version other than mls10 is rejected")
	func unsupportedProtocolVersionRejected() throws {
		for raw: UInt16 in [0x0000, 0x0002, 0xFFFF] {
			let bytes = Data([UInt8(raw >> 8), UInt8(raw & 0xFF), 0x00, 0x09, 0x00])
			#expect(
				throws: MLS.WireError.unsupportedProtocolVersion(
					MLS.ProtocolVersion(id: raw))
			) {
				_ = try Slim.Message(mlsEncoded: bytes)
			}
		}
	}

	@Test("a standalone GroupInfo with an inline signature is rejected")
	func standaloneGroupInfoRejectsInlineSignature() throws {
		let bad = Slim.Message.groupInfo(Fixture.inlineGroupInfo)
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signatureRef)) {
			_ = try bad.mlsEncoded()
		}

		var writer = MLS.Writer()
		try writer.encode(MLS.ProtocolVersion.mls10)
		try writer.encode(Slim.Draft01.WireFormat.groupInfo)
		try Fixture.inlineGroupInfo.encode(in: .encrypted, to: &writer)
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signatureRef)) {
			_ = try Slim.Message(mlsEncoded: writer.data)
		}
	}
}
