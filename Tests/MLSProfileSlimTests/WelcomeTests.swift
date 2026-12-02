import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSProfileSlim
import MLSTreeMath
import MLSVocabulary
import Testing

@Suite("SlimWelcome (draft-robert-mls-slim-01 §8-§8.3)")
struct WelcomeTests {
	typealias Slim = MLS.Slim

	private static func varintPrefix(_ count: Int) -> [UInt8] {
		count < 0x40 ? [UInt8(count)] : [0x40 | UInt8(count >> 8), UInt8(count & 0xFF)]
	}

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

	@Test(
		"encrypted group secrets are the type octet, the arm, then the ciphertext, for each recipient type",
		arguments: Fixture.suites)
	func encryptedGroupSecretsKnownAnswer(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		let nh = try provider.hash(Data()).count
		let refBytes = [UInt8](repeating: 0xAA, count: nh)
		let ciphertext = MLS.HpkeCiphertext(
			kemOutput: Data([0x11, 0x22]),
			ciphertext: Data([0x33, 0x44, 0x55]))
		let ctBytes: [UInt8] = [0x02, 0x11, 0x22, 0x03, 0x33, 0x44, 0x55]

		let byRef = Slim.EncryptedGroupSecrets(
			recipient: .keyPackageRef(Slim.KeyPackageRef(Data(refBytes))),
			encryptedGroupSecrets: ciphertext)
		let expectedByRef = Data([0x01] + Self.varintPrefix(nh) + refBytes + ctBytes)
		#expect(try byRef.mlsEncoded() == expectedByRef)
		#expect(try Slim.EncryptedGroupSecrets(mlsEncoded: expectedByRef) == byRef)

		let byLeaf = Slim.EncryptedGroupSecrets(
			recipient: .leafNodeIndex(MLS.LeafIndex(value: 5)),
			encryptedGroupSecrets: ciphertext)
		let expectedByLeaf = Data([0x02, 0x00, 0x00, 0x00, 0x05] + ctBytes)
		#expect(try byLeaf.mlsEncoded() == expectedByLeaf)
		#expect(try Slim.EncryptedGroupSecrets(mlsEncoded: expectedByLeaf) == byLeaf)
	}

	@Test("an unknown recipient identifier type is rejected")
	func unknownRecipientIdentifierTypeRejected() throws {
		for badType: UInt8 in [0, 3, 255] {
			let bytes = Data([badType, 0x01, 0xAA, 0x01, 0xBB, 0x01, 0xCC])
			#expect(
				throws: Slim.WireRuleError.unknownRecipientIdentifierType(
					Slim.RecipientIdentifierType(id: badType))
			) {
				_ = try Slim.EncryptedGroupSecrets(mlsEncoded: bytes)
			}
		}
	}

	@Test("WelcomeGroupInfo round-trips encrypted and plaintext")
	func welcomeGroupInfoRoundTripsEachVariant() throws {
		let variants: [Slim.WelcomeGroupInfo] = [
			.encrypted(Data([0xAA, 0xBB, 0xCC])),
			.plaintext(Self.clearGroupInfo),
		]
		for variant in variants {
			let bytes = try variant.mlsEncoded()
			let decoded = try Slim.WelcomeGroupInfo(mlsEncoded: bytes)
			#expect(decoded == variant)
			#expect(try decoded.mlsEncoded() == bytes)
		}
	}

	@Test("WelcomeGroupInfo is its type octet, then opaque<V> bytes or a clear GroupInfo")
	func welcomeGroupInfoKnownAnswer() throws {
		let encrypted = Slim.WelcomeGroupInfo.encrypted(Data([0xDE, 0xAD]))
		let expectedEncrypted = Data([0x01, 0x02, 0xDE, 0xAD])
		#expect(encrypted.infoType == .encrypted)
		#expect(try encrypted.mlsEncoded() == expectedEncrypted)
		#expect(try Slim.WelcomeGroupInfo(mlsEncoded: expectedEncrypted) == encrypted)

		let plaintext = Slim.WelcomeGroupInfo.plaintext(Self.clearGroupInfo)
		let expectedPlaintext = Data([0x02]) + Self.clearGroupInfoBytes
		#expect(plaintext.infoType == .plaintext)
		#expect(try plaintext.mlsEncoded() == expectedPlaintext)
		#expect(try Slim.WelcomeGroupInfo(mlsEncoded: expectedPlaintext) == plaintext)
	}

	@Test("a WelcomeGroupInfoType other than 1 or 2 is rejected")
	func unknownWelcomeGroupInfoTypeRejected() throws {
		for badType: UInt8 in [0, 3, 255] {
			#expect(throws: MLS.CodecError.unknownEnumValue(UInt64(badType))) {
				_ = try Slim.WelcomeGroupInfo(mlsEncoded: Data([badType, 0x00]))
			}
		}
	}

	@Test("a plaintext WelcomeGroupInfo with an inline signature is rejected")
	func plaintextGroupInfoRejectsInlineSignature() throws {
		let bad = Slim.WelcomeGroupInfo.plaintext(Self.inlineGroupInfo)
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signatureRef)) {
			_ = try bad.mlsEncoded()
		}
		var writer = MLS.Writer()
		writer.writeUInt8(2)
		try Self.inlineGroupInfo.encode(in: .encrypted, to: &writer)
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signatureRef)) {
			_ = try Slim.WelcomeGroupInfo(mlsEncoded: writer.data)
		}
	}

	@Test("a Welcome is suite, secrets, then the group_info presence octet")
	func welcomeKnownAnswer() throws {
		let secret = Slim.EncryptedGroupSecrets(
			recipient: .keyPackageRef(Slim.KeyPackageRef(Data([0xAA, 0xBB]))),
			encryptedGroupSecrets: MLS.HpkeCiphertext(
				kemOutput: Data([0x11]), ciphertext: Data([0x22])))
		let welcome = Slim.Welcome(
			cipherSuite: .init(id: 0x0001),
			secrets: [secret],
			groupInfo: .encrypted(Data([0xEE, 0xFF])))
		let prefix: [UInt8] = [
			0x00, 0x01,  // cipher_suite
			0x08, 0x01, 0x02, 0xAA, 0xBB, 0x01, 0x11, 0x01, 0x22,  // secrets<V>
		]
		let expected = Data(prefix + [0x01, 0x01, 0x02, 0xEE, 0xFF])
		#expect(try welcome.mlsEncoded() == expected)
		#expect(try Slim.Welcome(mlsEncoded: expected) == welcome)

		let absent = Slim.Welcome(
			cipherSuite: .init(id: 0x0001),
			secrets: [secret],
			groupInfo: nil)
		let expectedAbsent = Data(prefix + [0x00])
		#expect(try absent.mlsEncoded() == expectedAbsent)
		#expect(try Slim.Welcome(mlsEncoded: expectedAbsent) == absent)
	}

	@Test(
		"a Welcome without group_info or with plaintext group_info round-trips, leaf-index recipients included"
	)
	func welcomeRoundTripsWithAbsentGroupInfo() throws {
		let ct = MLS.HpkeCiphertext(kemOutput: Data([0x11]), ciphertext: Data([0x22]))
		let secrets = [
			Slim.EncryptedGroupSecrets(
				recipient: .keyPackageRef(
					Slim.KeyPackageRef(Data(repeating: 0xAA, count: 32))),
				encryptedGroupSecrets: ct),
			Slim.EncryptedGroupSecrets(
				recipient: .leafNodeIndex(MLS.LeafIndex(value: 2)),
				encryptedGroupSecrets: ct),
		]
		for groupInfo: Slim.WelcomeGroupInfo? in [nil, .plaintext(Self.clearGroupInfo)] {
			let welcome = Slim.Welcome(
				cipherSuite: .init(id: 0x0001),
				secrets: secrets,
				groupInfo: groupInfo)
			let bytes = try welcome.mlsEncoded()
			let decoded = try Slim.Welcome(mlsEncoded: bytes)
			#expect(decoded == welcome)
			#expect(try decoded.mlsEncoded() == bytes)
		}
	}

	@Test(
		"a leaf-index recipient beside an encrypted GroupInfo is rejected on decode and encode"
	)
	func leafIndexRecipientRejectedWithEncryptedGroupInfo() throws {
		let ct = MLS.HpkeCiphertext(kemOutput: Data([0x11]), ciphertext: Data([0x22]))
		let leafSecret = Slim.EncryptedGroupSecrets(
			recipient: .leafNodeIndex(MLS.LeafIndex(value: 2)),
			encryptedGroupSecrets: ct)
		let info = Slim.WelcomeGroupInfo.encrypted(Data([0xEE, 0xFF]))
		let bad = Slim.Welcome(
			cipherSuite: .init(id: 0x0001),
			secrets: [leafSecret],
			groupInfo: info)
		#expect(throws: Slim.WireRuleError.leafIndexRecipientWithEncryptedGroupInfo) {
			_ = try bad.mlsEncoded()
		}

		var writer = MLS.Writer()
		try writer.encode(MLS.CipherSuite(id: 0x0001))
		try writer.encodeVector([leafSecret])
		try writer.encodeOptional(Optional(info))
		#expect(throws: Slim.WireRuleError.leafIndexRecipientWithEncryptedGroupInfo) {
			_ = try Slim.Welcome(mlsEncoded: writer.data)
		}
	}
}
