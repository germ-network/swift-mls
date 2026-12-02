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

	private static func makeGroupInfo(signature: Slim.SignatureOrRef) -> Slim.GroupInfo {
		Slim.GroupInfo(
			groupContext: MLS.GroupContext(
				version: .mls10,
				cipherSuite: .init(id: 0x0001),
				groupID: Data([0xAA]),
				epoch: 1,
				treeHash: Data([0x11, 0x22]),
				confirmedTranscriptHash: Data([0x33, 0x44]),
				extensions: [Slim.slimMLSExtension]),
			extensions: [],
			confirmationTag: MLS.ConfirmationTag(Data([0x55, 0x66])),
			signer: MLS.LeafIndex(value: 0),
			signature: signature)
	}

	private static let clearGroupInfo = makeGroupInfo(
		signature: .signatureRef(Slim.SignatureRef(Data([0x77, 0x88]))))

	private static let inlineGroupInfo = makeGroupInfo(
		signature: .signature(Slim.Signature(Data([0x99, 0xAA]))))

	private static let clearGroupInfoBytes = Data([
		0x00, 0x01, 0x00, 0x01, 0x01, 0xAA,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
		0x02, 0x11, 0x22, 0x02, 0x33, 0x44,
		0x03, 0x00, 0x0C, 0x00,
		0x00,
		0x02, 0x55, 0x66,
		0x00, 0x00, 0x00, 0x00,
		0x02, 0x02, 0x77, 0x88,
	])

	@Test("a message starts with mls10 then the slim wire format")
	func headerKnownAnswer() throws {
		let giMsg = Slim.Message.groupInfo(Self.clearGroupInfo)
		let expectedGI = Data([0x00, 0x01, 0x00, 0x09]) + Self.clearGroupInfoBytes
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
			groupInfo: .plaintext(Self.clearGroupInfo))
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
			(.groupInfo(Self.clearGroupInfo), Slim.Draft01.WireFormat.groupInfo),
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
		let caps = MLS.Capabilities(
			versions: [.mls10], cipherSuites: [suite],
			extensions: [], proposals: [], credentials: [.init(.basic)])
		let tbs = try Slim.LeafNodeTBS(
			encryptionKeyRef: Slim.HPKEPublicKeyRef(Data(repeating: 0x11, count: nh)),
			signatureKeyRef: Slim.SignaturePublicKeyRef(
				Data(repeating: 0x22, count: nh)),
			credentialRef: Slim.CredentialRef(Data(repeating: 0x33, count: nh)),
			capabilities: caps,
			source: .keyPackage(MLS.Lifetime(notBefore: 10, notAfter: 20)),
			extensions: [],
			placement: .keyPackage)
		let leaf = try Slim.LeafNode(
			tbs: tbs,
			signatureRef: Slim.SignatureRef(Data(repeating: 0x44, count: nh)),
			proof: Slim.KeyPackageMerkleProof(leafIndex: 0, treeSize: 1, path: []))
		let kp = Slim.KeyPackage(
			outerKeyPackage: Slim.OuterKeyPackage(
				version: .mls10,
				cipherSuite: suite,
				initKeyRef: Slim.HPKEPublicKeyRef(Data(repeating: 0xAA, count: nh)),
				extensions: []),
			leafNode: leaf)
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
		let bad = Slim.Message.groupInfo(Self.inlineGroupInfo)
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signatureRef)) {
			_ = try bad.mlsEncoded()
		}

		var writer = MLS.Writer()
		try writer.encode(MLS.ProtocolVersion.mls10)
		try writer.encode(Slim.Draft01.WireFormat.groupInfo)
		try Self.inlineGroupInfo.encode(in: .encrypted, to: &writer)
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signatureRef)) {
			_ = try Slim.Message(mlsEncoded: writer.data)
		}
	}
}
