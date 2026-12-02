import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSProfileSlim
import MLSTreeMath
import MLSVocabulary
import Testing

@Suite("Slim framing (draft-robert-mls-slim-01 §9-§9.2)")
struct FramingTests {
	typealias Slim = MLS.Slim

	private static func varintPrefix(_ count: Int) -> [UInt8] {
		count < 0x40 ? [UInt8(count)] : [0x40 | UInt8(count >> 8), UInt8(count & 0xFF)]
	}

	private static func encodeAuth(
		_ auth: Slim.FramedContentAuthData, contentType: MLS.ContentType,
		in envelope: Slim.Envelope
	) throws -> Data {
		var writer = MLS.Writer()
		try auth.encode(contentType: contentType, in: envelope, to: &writer)
		return writer.data
	}

	private static func decodeAuth(
		_ bytes: Data, contentType: MLS.ContentType, in envelope: Slim.Envelope
	) throws -> Slim.FramedContentAuthData {
		var reader = MLS.Reader(bytes)
		let decoded = try Slim.FramedContentAuthData.decode(
			contentType: contentType, in: envelope, from: &reader)
		try reader.finish()
		return decoded
	}

	@Test("auth data is a presence octet, the SignatureOrRef, then the tag for commits")
	func authDataKnownAnswer() throws {
		let refAuth = Slim.FramedContentAuthData(
			signature: .signatureRef(
				Slim.SignatureRef(Data([0xAA, 0xBB, 0xCC, 0xDD]))),
			confirmationTag: nil)
		let expectedRefBytes = Data([0x01, 0x02, 0x04, 0xAA, 0xBB, 0xCC, 0xDD])
		#expect(
			try Self.encodeAuth(refAuth, contentType: .application, in: .clear)
				== expectedRefBytes)
		#expect(
			try Self.decodeAuth(expectedRefBytes, contentType: .application, in: .clear)
				== refAuth)

		let commitAuth = Slim.FramedContentAuthData(
			signature: .signature(Slim.Signature(Data([0x11, 0x22, 0x33]))),
			confirmationTag: MLS.ConfirmationTag(Data([0xEE, 0xFF])))
		let expectedCommitBytes = Data([
			0x01, 0x01, 0x03, 0x11, 0x22, 0x33, 0x02, 0xEE, 0xFF,
		])
		#expect(
			try Self.encodeAuth(commitAuth, contentType: .commit, in: .encrypted)
				== expectedCommitBytes)
		#expect(
			try Self.decodeAuth(
				expectedCommitBytes, contentType: .commit, in: .encrypted)
				== commitAuth)

		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signatureRef)) {
			_ = try Self.encodeAuth(commitAuth, contentType: .commit, in: .clear)
		}
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signatureRef)) {
			_ = try Self.decodeAuth(
				expectedCommitBytes, contentType: .commit, in: .clear)
		}
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signature)) {
			_ = try Self.encodeAuth(refAuth, contentType: .application, in: .encrypted)
		}
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signature)) {
			_ = try Self.decodeAuth(
				expectedRefBytes, contentType: .application, in: .encrypted)
		}
	}

	@Test(
		"auth data carries a confirmation tag exactly for commits; a commit without one does not encode"
	)
	func authDataConfirmationTagOnlyForCommit() throws {
		let sig = Slim.SignatureOrRef.signatureRef(Slim.SignatureRef(Data([0xAA, 0xBB])))
		let commitWithoutTag = Slim.FramedContentAuthData(
			signature: sig, confirmationTag: nil)
		#expect(throws: MLS.FramingError.confirmationTagMissing) {
			_ = try Self.encodeAuth(commitWithoutTag, contentType: .commit, in: .clear)
		}

		let tag = MLS.ConfirmationTag(Data([0xCC, 0xDD]))
		for contentType: MLS.ContentType in [.application, .proposal] {
			let withExtraTag = Slim.FramedContentAuthData(
				signature: sig, confirmationTag: tag)
			let withoutTag = Slim.FramedContentAuthData(
				signature: sig, confirmationTag: nil)
			let encoded = try Self.encodeAuth(
				withExtraTag, contentType: contentType, in: .clear)
			#expect(
				encoded
					== (try Self.encodeAuth(
						withoutTag, contentType: contentType, in: .clear)))
			#expect(
				try Self.decodeAuth(
					encoded, contentType: contentType, in: .clear)
					== withoutTag)
		}
	}

	@Test(
		"in a public message an inline signature is rejected on decode and encode",
		.disabled("pending implementation"))
	func publicEnvelopeRejectsInlineSignature() throws {}

	@Test(
		"in private content a signature_ref is rejected on decode and encode",
		.disabled("pending implementation"))
	func privateEnvelopeRejectsSignatureRef() throws {}

	@Test("application and proposal content without a signature is rejected")
	func missingSignatureRejectedForApplicationAndProposal() throws {
		for contentType: MLS.ContentType in [.application, .proposal] {
			for envelope: Slim.Envelope in [.clear, .encrypted] {
				#expect(throws: Slim.WireRuleError.signatureMissing(contentType)) {
					_ = try Self.decodeAuth(
						Data([0x00]), contentType: contentType,
						in: envelope)
				}
			}
		}
	}

	@Test("a commit without a framing signature is rejected as a single-signature commit")
	func commitWithoutSignatureIsSingleSignatureCommit() throws {
		let bytes = Data([0x00, 0x02, 0xEE, 0xFF])
		for envelope: Slim.Envelope in [.clear, .encrypted] {
			#expect(throws: Slim.WireRuleError.singleSignatureCommit) {
				_ = try Self.decodeAuth(
					bytes, contentType: .commit, in: envelope)
			}
		}
	}

	@Test(
		"remove, PSK, reinit, external init, group context extensions and app data update round-trip"
	)
	func leaflessProposalsRoundTrip() throws {
		let proposals: [(Slim.Proposal, MLS.KnownProposalType)] = [
			(.remove(MLS.LeafIndex(value: 3)), .remove),
			(
				.preSharedKey(
					.external(
						pskID: Data([0x01, 0x02]),
						nonce: Data([0x03, 0x04]))),
				.preSharedKey
			),
			(
				.reInit(
					MLS.ReInitProposal(
						groupID: Data([0xAA]), version: .mls10,
						cipherSuite: .init(id: 0x0001),
						extensions: [Slim.slimMLSExtension])),
				.reInit
			),
			(
				.externalInit(
					MLS.ExternalInitProposal(
						kemOutput: Data([0x11, 0x22, 0x33]))),
				.externalInit
			),
			(.groupContextExtensions([Slim.slimMLSExtension]), .groupContextExtensions),
			(
				// component_id uses the default uint16 wire width.
				.appDataUpdate(
					MLS.Extensions.AppDataUpdate(
						componentID: .init(0x8001),
						operation: .update(Data([0xDE, 0xAD])))),
				.appDataUpdate
			),
		]
		for (proposal, expectedType) in proposals {
			#expect(proposal.proposalType == MLS.ProposalType(expectedType))
			let bytes = try proposal.mlsEncoded()
			let decoded = try Slim.Proposal(mlsEncoded: bytes)
			#expect(decoded == proposal)
			#expect(try decoded.mlsEncoded() == bytes)
		}

		let dup = Slim.Proposal.groupContextExtensions([
			Slim.slimMLSExtension, Slim.slimMLSExtension,
		])
		#expect(
			throws: MLS.WireError.duplicateExtensionType(
				Slim.Draft01.ExtensionType.slimMLS)
		) {
			_ = try dup.mlsEncoded()
		}
		let dupBytes = Data([0x00, 0x07, 0x06, 0x00, 0x0C, 0x00, 0x00, 0x0C, 0x00])
		#expect(
			throws: MLS.WireError.duplicateExtensionType(
				Slim.Draft01.ExtensionType.slimMLS)
		) {
			_ = try Slim.Proposal(mlsEncoded: dupBytes)
		}
	}

	@Test("each leafless proposal is its uint16 type then its RFC 9420 body")
	func leaflessProposalsKnownAnswer() throws {
		let cases: [(Slim.Proposal, [UInt8])] = [
			(.remove(MLS.LeafIndex(value: 3)), [0x00, 0x03, 0x00, 0x00, 0x00, 0x03]),
			(
				.preSharedKey(.external(pskID: Data([0xAA]), nonce: Data([0xBB]))),
				[0x00, 0x04, 0x01, 0x01, 0xAA, 0x01, 0xBB]
			),
			(
				.reInit(
					MLS.ReInitProposal(
						groupID: Data([0xAA]), version: .mls10,
						cipherSuite: .init(id: 0x0001),
						extensions: [Slim.slimMLSExtension])),
				[
					0x00, 0x05, 0x01, 0xAA, 0x00, 0x01, 0x00, 0x01,
					0x03, 0x00, 0x0C, 0x00,
				]
			),
			(
				.externalInit(
					MLS.ExternalInitProposal(kemOutput: Data([0x11, 0x22]))),
				[0x00, 0x06, 0x02, 0x11, 0x22]
			),
			(
				.groupContextExtensions([Slim.slimMLSExtension]),
				[0x00, 0x07, 0x03, 0x00, 0x0C, 0x00]
			),
			(
				// component_id uses the default uint16 wire width.
				.appDataUpdate(
					MLS.Extensions.AppDataUpdate(
						componentID: .init(0x8001),
						operation: .update(Data([0xDE, 0xAD])))),
				[0x00, 0x08, 0x80, 0x01, 0x01, 0x02, 0xDE, 0xAD]
			),
		]
		for (proposal, expectedBytes) in cases {
			let expected = Data(expectedBytes)
			#expect(try proposal.mlsEncoded() == expected)
			#expect(try Slim.Proposal(mlsEncoded: expected) == proposal)
		}
	}

	@Test(
		"add and update proposals round-trip with slim key packages and leaves",
		.disabled("pending implementation"), arguments: Fixture.suites)
	func addAndUpdateProposalsRoundTrip(suite: MLS.CipherSuite) throws {}

	@Test("an unknown or custom proposal type is rejected")
	func unknownProposalTypeRejected() throws {
		for raw: UInt16 in [0x0000, 0x0009, 0xF001, 0xFD07, 0xFD09] {
			let bytes = Data([UInt8(raw >> 8), UInt8(raw & 0xFF), 0x00])
			#expect(throws: MLS.WireError.unknownProposalType(raw)) {
				_ = try Slim.Proposal(mlsEncoded: bytes)
			}
		}
	}

	@Test(
		"a ProposalOrRef round-trips as a proposal and as a reference; an unknown tag is rejected"
	)
	func proposalOrRefRoundTrips() throws {
		let items: [Slim.ProposalOrRef] = [
			.proposal(.remove(MLS.LeafIndex(value: 2))),
			.reference(MLS.HashReference(Data(repeating: 0xAB, count: 32))),
		]
		for item in items {
			let bytes = try item.mlsEncoded()
			let decoded = try Slim.ProposalOrRef(mlsEncoded: bytes)
			#expect(decoded == item)
			#expect(try decoded.mlsEncoded() == bytes)
		}
		for badTag: UInt8 in [0, 3] {
			#expect(throws: MLS.WireError.unknownProposalOrRefType(badTag)) {
				_ = try Slim.ProposalOrRef(mlsEncoded: Data([badTag, 0x00]))
			}
		}
	}

	@Test("ProposalOrRef tags a proposal 1 and a reference 2")
	func proposalOrRefKnownAnswer() throws {
		let prop = Slim.ProposalOrRef.proposal(.remove(MLS.LeafIndex(value: 2)))
		let expectedProp = Data([0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x02])
		#expect(try prop.mlsEncoded() == expectedProp)
		#expect(try Slim.ProposalOrRef(mlsEncoded: expectedProp) == prop)

		let ref = Slim.ProposalOrRef.reference(MLS.HashReference(Data([0xAA, 0xBB])))
		let expectedRef = Data([0x02, 0x02, 0xAA, 0xBB])
		#expect(try ref.mlsEncoded() == expectedRef)
		#expect(try Slim.ProposalOrRef(mlsEncoded: expectedRef) == ref)
	}

	@Test("a SlimCommit without a path round-trips with its presence octet")
	func commitWithoutPathRoundTrips() throws {
		let commits = [
			Slim.Commit(proposals: [], path: nil),
			Slim.Commit(
				proposals: [
					.proposal(.remove(MLS.LeafIndex(value: 1))),
					.reference(
						MLS.HashReference(Data(repeating: 0xAA, count: 32))),
				],
				path: nil),
		]
		for commit in commits {
			let bytes = try commit.mlsEncoded()
			let decoded = try Slim.Commit(mlsEncoded: bytes)
			#expect(decoded == commit)
			#expect(try decoded.mlsEncoded() == bytes)
		}
		#expect(throws: MLS.CodecError.invalidOptionalPresence(2)) {
			_ = try Slim.Commit(mlsEncoded: Data([0x00, 0x02]))
		}
	}

	@Test("a pathless SlimCommit is the proposals vector then presence octet 0")
	func commitWithoutPathKnownAnswer() throws {
		let commit = Slim.Commit(
			proposals: [.reference(MLS.HashReference(Data([0xAA, 0xBB])))],
			path: nil)
		let expected = Data([0x04, 0x02, 0x02, 0xAA, 0xBB, 0x00])
		#expect(try commit.mlsEncoded() == expected)
		#expect(try Slim.Commit(mlsEncoded: expected) == commit)
	}

	@Test(
		"a SlimCommit with an update path round-trips", .disabled("pending implementation"),
		arguments: Fixture.suites)
	func commitWithPathRoundTrips(suite: MLS.CipherSuite) throws {}

	@Test(
		"SlimUpdatePathNode is a key ref then a vector of ciphertext refs",
		arguments: Fixture.suites)
	func updatePathNodeKnownAnswer(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		let nh = try provider.hash(Data()).count
		let keyBytes = [UInt8](repeating: 0x11, count: nh)
		let ct1Bytes = [UInt8](repeating: 0x22, count: nh)
		let ct2Bytes = [UInt8](repeating: 0x33, count: nh)
		let node = Slim.UpdatePathNode(
			encryptionKeyRef: Slim.HPKEPublicKeyRef(Data(keyBytes)),
			encryptedPathSecretRefs: [
				Slim.HPKECiphertextRef(Data(ct1Bytes)),
				Slim.HPKECiphertextRef(Data(ct2Bytes)),
			])
		let ct1Encoded = Self.varintPrefix(nh) + ct1Bytes
		let ct2Encoded = Self.varintPrefix(nh) + ct2Bytes
		let vectorBody = ct1Encoded + ct2Encoded
		let expected = Data(
			Self.varintPrefix(nh) + keyBytes + Self.varintPrefix(vectorBody.count)
				+ vectorBody)
		#expect(try node.mlsEncoded() == expected)
		#expect(try Slim.UpdatePathNode(mlsEncoded: expected) == node)
	}

	@Test(
		"SlimFramedContent bytes for application content",
		.disabled("pending implementation"))
	func framedContentKnownAnswer() throws {}

	@Test(
		"SlimFramedContent round-trips for application, proposal and commit",
		.disabled("pending implementation"))
	func framedContentRoundTripsEachContentType() throws {}

	@Test("an unknown content type is rejected", .disabled("pending implementation"))
	func unknownContentTypeRejected() throws {}

	@Test(
		"a member public message is content, auth data, then membership tag",
		.disabled("pending implementation"))
	func publicMessageKnownAnswer() throws {}

	@Test(
		"a public message carries a membership tag exactly for member senders",
		.disabled("pending implementation"))
	func publicMessageMembershipTagFollowsSender() throws {}

	@Test(
		"private message content round-trips with padding",
		.disabled("pending implementation"))
	func privateContentPaddingRoundTrips() throws {}

	@Test(
		"private content is the body, then auth data, then zero padding",
		.disabled("pending implementation"))
	func privateContentKnownAnswer() throws {}

	@Test("non-zero padding is rejected", .disabled("pending implementation"))
	func privateContentRejectsNonZeroPadding() throws {}

	@Test(
		"authenticated content with a non-slim-framing wire format is rejected",
		.disabled("pending implementation"))
	func authenticatedContentRejectsNonSlimWireFormat() throws {}

	@Test(
		"authenticated content is wire format, framed content, then auth data",
		.disabled("pending implementation"))
	func authenticatedContentKnownAnswer() throws {}

	@Test(
		"slim public framing requires a signature_ref and slim private framing an inline signature",
		.disabled("pending implementation"))
	func authenticatedContentEnvelopeFollowsWireFormat() throws {}

	@Test(
		"the TBS includes the group context only for senders that bind it",
		.disabled("pending implementation"))
	func toBeSignedBindsContextOnlyForMemberSenders() throws {}

	@Test(
		"the TBM is the TBS followed by the slim auth data bytes",
		.disabled("pending implementation"))
	func toBeMACedIsTBSThenSlimAuthData() throws {}

	@Test(
		"the confirmed transcript hash input is wire format and content only",
		.disabled("pending implementation"))
	func confirmedTranscriptHashInputOmitsSignature() throws {}

	@Test(
		"a proposal ref is RefHash over the encoded authenticated content",
		.disabled("pending implementation"), arguments: Fixture.suites)
	func proposalRefKnownAnswer(suite: MLS.CipherSuite) throws {}
}
