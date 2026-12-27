import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSProfileSlim
import MLSTreeMath
import MLSVocabulary
import Testing

@Suite("SlimGroupInfo (draft-robert-mls-slim-01 §5.3)")
struct GroupInfoTests {
	typealias Slim = MLS.Slim

	private static func context(suite: MLS.CipherSuite = .init(id: 0x0001), nh: Int = 32)
		-> MLS.GroupContext
	{
		MLS.GroupContext(
			version: .mls10,
			cipherSuite: suite,
			groupID: Data([0x01, 0x02, 0x03]),
			epoch: 7,
			treeHash: Data(repeating: 0xAA, count: nh),
			confirmedTranscriptHash: Data(repeating: 0xBB, count: nh),
			extensions: [Slim.slimMLSExtension])
	}

	private static func makeGroupInfo(
		suite: MLS.CipherSuite = .init(id: 0x0001),
		nh: Int = 32,
		extensions: [MLS.Extension] = [
			MLS.Extension(
				type: Slim.Draft01.ExtensionType.slimExternalPub,
				data: Data([0x02, 0xCC, 0xDD]))
		],
		signature: Slim.SignatureOrRef
	) -> Slim.GroupInfo {
		Slim.GroupInfo(
			groupContext: context(suite: suite, nh: nh),
			extensions: extensions,
			confirmationTag: MLS.ConfirmationTag(Data(repeating: 0xCC, count: nh)),
			signer: MLS.LeafIndex(value: 2),
			signature: signature)
	}

	private static func encode(_ info: Slim.GroupInfo, in envelope: Slim.Envelope) throws
		-> Data
	{
		var writer = MLS.Writer()
		try info.encode(in: envelope, to: &writer)
		return writer.data
	}

	private static func decode(_ bytes: Data, in envelope: Slim.Envelope) throws
		-> Slim.GroupInfo
	{
		var reader = MLS.Reader(bytes)
		let decoded = try Slim.GroupInfo.decode(in: envelope, from: &reader)
		try reader.finish()
		return decoded
	}

	/// Bytes written without `encode(in:to:)`'s checks, so decode sees RFC 9420
	/// or duplicate extensions that encode refuses.
	private static func rawBytes(
		extensions: [MLS.Extension],
		signature: Slim.SignatureOrRef
	) throws -> Data {
		var writer = MLS.Writer()
		try writer.encode(context())
		try writer.encodeVector(extensions)
		try writer.encode(MLS.ConfirmationTag(Data(repeating: 0xCC, count: 32)))
		try writer.encode(MLS.LeafIndex(value: 2))
		try writer.encode(signature)
		return writer.data
	}

	@Test(
		"a GroupInfo round-trips in the envelope its signature variant matches",
		arguments: Fixture.suites)
	func roundTripInEachEnvelope(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		let nh = try provider.hash(Data()).count
		let cases: [(Slim.Envelope, Slim.SignatureOrRef)] = [
			(
				.clear,
				.signatureRef(Slim.SignatureRef(Data(repeating: 0x44, count: nh)))
			),
			(.encrypted, .signature(Slim.Signature(Data(repeating: 0x55, count: 64)))),
		]
		for (envelope, sig) in cases {
			let info = Self.makeGroupInfo(suite: suite, nh: nh, signature: sig)
			let bytes = try Self.encode(info, in: envelope)
			let decoded = try Self.decode(bytes, in: envelope)
			#expect(decoded == info)
			#expect(try Self.encode(decoded, in: envelope) == bytes)
		}
	}

	@Test("GroupInfo bytes are context, extensions, tag, signer, then SignatureOrRef")
	func encodingKnownAnswer() throws {
		let ctx = MLS.GroupContext(
			version: .mls10,
			cipherSuite: .init(id: 0x0001),
			groupID: Data([0xAA]),
			epoch: 1,
			treeHash: Data([0x11, 0x22]),
			confirmedTranscriptHash: Data([0x33, 0x44]),
			extensions: [Slim.slimMLSExtension])
		let ext = MLS.Extension(
			type: Slim.Draft01.ExtensionType.slimExternalPub,
			data: Data([0x02, 0xEE, 0xFF]))
		let tag = MLS.ConfirmationTag(Data([0x55, 0x66]))
		let sigRef = Slim.SignatureRef(Data([0x77, 0x88]))
		let info = Slim.GroupInfo(
			groupContext: ctx,
			extensions: [ext],
			confirmationTag: tag,
			signer: MLS.LeafIndex(value: 3),
			signature: .signatureRef(sigRef))

		let expectedTBS = Data(
			[
				0x00, 0x01,  // version mls10
				0x00, 0x01,  // cipher_suite 0x0001
				0x01, 0xAA,  // group_id
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,  // epoch 1
				0x02, 0x11, 0x22,  // tree_hash
				0x02, 0x33, 0x44,  // confirmed_transcript_hash
				0x03, 0x00, 0x0C, 0x00,  // context.extensions = [slim_mls]
				// gi.extensions = [slim_external_pub]
				0x06, 0x00, 0x0E, 0x03, 0x02, 0xEE, 0xFF,
				0x02, 0x55, 0x66,  // confirmation_tag
				0x00, 0x00, 0x00, 0x03,  // signer = 3
			])
		let expected = expectedTBS + Data([0x02, 0x02, 0x77, 0x88])  // signature_ref

		#expect(try Self.encode(info, in: .clear) == expected)
		#expect(try Self.decode(expected, in: .clear) == info)
	}

	@Test("SlimGroupInfoTBS is every field except the signature")
	func toBeSignedKnownAnswer() throws {
		let ctx = MLS.GroupContext(
			version: .mls10,
			cipherSuite: .init(id: 0x0001),
			groupID: Data([0xAA]),
			epoch: 1,
			treeHash: Data([0x11, 0x22]),
			confirmedTranscriptHash: Data([0x33, 0x44]),
			extensions: [Slim.slimMLSExtension])
		let ext = MLS.Extension(
			type: Slim.Draft01.ExtensionType.slimExternalPub,
			data: Data([0x02, 0xEE, 0xFF]))
		let info = Slim.GroupInfo(
			groupContext: ctx,
			extensions: [ext],
			confirmationTag: MLS.ConfirmationTag(Data([0x55, 0x66])),
			signer: MLS.LeafIndex(value: 3),
			signature: .signature(Slim.Signature(Data([0x99]))))

		let expectedTBS = Data(
			[
				0x00, 0x01, 0x00, 0x01, 0x01, 0xAA,
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
				0x02, 0x11, 0x22, 0x02, 0x33, 0x44,
				0x03, 0x00, 0x0C, 0x00,
				0x06, 0x00, 0x0E, 0x03, 0x02, 0xEE, 0xFF,
				0x02, 0x55, 0x66,
				0x00, 0x00, 0x00, 0x03,
			])
		#expect(try info.toBeSigned() == expectedTBS)
	}

	@Test("in the clear, an inline signature is rejected")
	func clearEnvelopeRejectsInlineSignature() throws {
		let inlineInfo = Self.makeGroupInfo(
			signature: .signature(Slim.Signature(Data(repeating: 0x55, count: 64))))
		let bytes = try Self.encode(inlineInfo, in: .encrypted)
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signatureRef)) {
			_ = try Self.decode(bytes, in: .clear)
		}
	}

	@Test("inside encryption, a signature_ref is rejected")
	func encryptedEnvelopeRejectsSignatureRef() throws {
		let refInfo = Self.makeGroupInfo(
			signature: .signatureRef(
				Slim.SignatureRef(Data(repeating: 0x44, count: 32))))
		let bytes = try Self.encode(refInfo, in: .clear)
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signature)) {
			_ = try Self.decode(bytes, in: .encrypted)
		}
	}

	@Test("encoding refuses a signature variant the envelope forbids")
	func encodeRefusesWrongSignatureVariant() throws {
		let inlineInfo = Self.makeGroupInfo(
			signature: .signature(Slim.Signature(Data(repeating: 0x55, count: 64))))
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signatureRef)) {
			_ = try Self.encode(inlineInfo, in: .clear)
		}

		let refInfo = Self.makeGroupInfo(
			signature: .signatureRef(
				Slim.SignatureRef(Data(repeating: 0x44, count: 32))))
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signature)) {
			_ = try Self.encode(refInfo, in: .encrypted)
		}
	}

	@Test("an RFC 9420 ratchet_tree extension is rejected on decode and encode")
	func rejectsRFC9420RatchetTreeExtension() throws {
		let rfcType = MLS.ExtensionType(.ratchetTree)
		let ext = MLS.Extension(type: rfcType, data: Data([0x01, 0x00]))
		let sig = Slim.SignatureOrRef.signatureRef(
			Slim.SignatureRef(Data(repeating: 0x44, count: 32)))
		let info = Self.makeGroupInfo(extensions: [ext], signature: sig)
		#expect(throws: Slim.WireRuleError.replacedRFC9420Extension(rfcType)) {
			_ = try Self.encode(info, in: .clear)
		}
		let raw = try Self.rawBytes(extensions: [ext], signature: sig)
		#expect(throws: Slim.WireRuleError.replacedRFC9420Extension(rfcType)) {
			_ = try Self.decode(raw, in: .clear)
		}
	}

	@Test("an RFC 9420 external_pub extension is rejected on decode and encode")
	func rejectsRFC9420ExternalPubExtension() throws {
		let rfcType = MLS.ExtensionType(.externalPub)
		let ext = MLS.Extension(type: rfcType, data: Data([0x02, 0xAA, 0xBB]))
		let sig = Slim.SignatureOrRef.signatureRef(
			Slim.SignatureRef(Data(repeating: 0x44, count: 32)))
		let info = Self.makeGroupInfo(extensions: [ext], signature: sig)
		#expect(throws: Slim.WireRuleError.replacedRFC9420Extension(rfcType)) {
			_ = try Self.encode(info, in: .clear)
		}
		let raw = try Self.rawBytes(extensions: [ext], signature: sig)
		#expect(throws: Slim.WireRuleError.replacedRFC9420Extension(rfcType)) {
			_ = try Self.decode(raw, in: .clear)
		}
	}

	@Test("duplicate extension types are rejected")
	func duplicateExtensionTypesRejected() throws {
		let ext = MLS.Extension(
			type: Slim.Draft01.ExtensionType.slimExternalPub,
			data: Data([0x02, 0xCC, 0xDD]))
		let sig = Slim.SignatureOrRef.signatureRef(
			Slim.SignatureRef(Data(repeating: 0x44, count: 32)))
		let info = Self.makeGroupInfo(extensions: [ext, ext], signature: sig)
		#expect(throws: MLS.WireError.duplicateExtensionType(ext.type)) {
			_ = try Self.encode(info, in: .clear)
		}
		let raw = try Self.rawBytes(extensions: [ext, ext], signature: sig)
		#expect(throws: MLS.WireError.duplicateExtensionType(ext.type)) {
			_ = try Self.decode(raw, in: .clear)
		}
	}
}
