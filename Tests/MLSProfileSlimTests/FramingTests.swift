import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSProfileSlim
import MLSVocabulary
import Testing

@Suite("Slim framing (draft-robert-mls-slim-01 §9-§9.2)")
struct FramingTests {
	typealias Slim = MLS.Slim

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
		"remove, PSK, reinit, external init, group context extensions and app data update round-trip",
		.disabled("pending implementation"))
	func leaflessProposalsRoundTrip() throws {}

	@Test(
		"each leafless proposal is its uint16 type then its RFC 9420 body",
		.disabled("pending implementation"))
	func leaflessProposalsKnownAnswer() throws {}

	@Test(
		"add and update proposals round-trip with slim key packages and leaves",
		.disabled("pending implementation"), arguments: Fixture.suites)
	func addAndUpdateProposalsRoundTrip(suite: MLS.CipherSuite) throws {}

	@Test("an unknown or custom proposal type is rejected", .disabled("pending implementation"))
	func unknownProposalTypeRejected() throws {}

	@Test(
		"a ProposalOrRef round-trips as a proposal and as a reference; an unknown tag is rejected",
		.disabled("pending implementation"))
	func proposalOrRefRoundTrips() throws {}

	@Test(
		"ProposalOrRef tags a proposal 1 and a reference 2",
		.disabled("pending implementation"))
	func proposalOrRefKnownAnswer() throws {}

	@Test(
		"a SlimCommit without a path round-trips with its presence octet",
		.disabled("pending implementation"))
	func commitWithoutPathRoundTrips() throws {}

	@Test(
		"a pathless SlimCommit is the proposals vector then presence octet 0",
		.disabled("pending implementation"))
	func commitWithoutPathKnownAnswer() throws {}

	@Test(
		"a SlimCommit with an update path round-trips", .disabled("pending implementation"),
		arguments: Fixture.suites)
	func commitWithPathRoundTrips(suite: MLS.CipherSuite) throws {}

	@Test(
		"SlimUpdatePathNode is a key ref then a vector of ciphertext refs",
		.disabled("pending implementation"), arguments: Fixture.suites)
	func updatePathNodeKnownAnswer(suite: MLS.CipherSuite) throws {}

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
