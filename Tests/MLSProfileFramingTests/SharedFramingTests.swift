import Foundation
import MLSCodec
import MLSFraming
import MLSProfileRFC9420
import MLSProfileSlim
import MLSTreeMath
import MLSVocabulary
import Testing

@Suite("Framing shared by both profiles")
struct SharedFramingTests {
	enum Profile: CaseIterable, Sendable {
		case rfc9420
		case slim
	}

	@Test(
		"framed content of each type has the pinned bytes and decodes back",
		arguments: Profile.allCases)
	func framedContentKnownAnswers(profile: Profile) throws {
		switch profile {
		case .rfc9420:
			try checkKnownAnswers(
				remove: MLS.RFC9420.Proposal.remove(MLS.LeafIndex(value: 2)),
				emptyCommit: MLS.RFC9420.Commit(proposals: [], path: nil))
		case .slim:
			try checkKnownAnswers(
				remove: MLS.Slim.Proposal.remove(MLS.LeafIndex(value: 2)),
				emptyCommit: MLS.Slim.Commit(proposals: [], path: nil))
		}
	}

	@Test(
		"an unknown content type is rejected in framed and private content",
		arguments: Profile.allCases)
	func unknownContentTypeRejected(profile: Profile) throws {
		for badType: UInt8 in [0, 4] {
			let unknown = MLS.ContentType(id: badType)
			let error = MLS.WireError.unknownContentType(unknown)
			// The body is a valid application body, so only the type can be at fault.
			let framed = Self.header + Data([badType, 0x01, 0xDD])
			// application_data, then a one-byte signature.
			let privatePlaintext = Data([0x01, 0xDD, 0x01, 0xAA])

			switch profile {
			case .rfc9420:
				#expect(throws: error) {
					_ = try MLS.RFC9420.FramedContent(mlsEncoded: framed)
				}
				#expect(throws: error) {
					_ = try MLS.RFC9420.PrivateMessageContent.decode(
						privatePlaintext, contentType: unknown)
				}
			case .slim:
				#expect(throws: error) {
					_ = try MLS.Slim.FramedContent(mlsEncoded: framed)
				}
				#expect(throws: error) {
					_ = try MLS.Slim.PrivateMessageContent.decode(
						privatePlaintext, contentType: unknown)
				}
			}
		}
	}

	private static let header = Data([
		0x02, 0xAA, 0xBB,  // group_id
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,  // epoch
		0x01, 0x00, 0x00, 0x00, 0x01,  // sender = member(1)
		0x01, 0xCC,  // authenticated_data
	])

	private func checkKnownAnswers<Proposal: MLSCodable, Commit: MLSCodable>(
		remove: Proposal, emptyCommit: Commit
	) throws where Proposal: Sendable & Equatable, Commit: Sendable & Equatable {
		let cases: [(MLS.Framing.Content<Proposal, Commit>, [UInt8])] = [
			(.application(Data([0xDD, 0xEE])), [0x01, 0x02, 0xDD, 0xEE]),
			// proposal_type = remove, removed = 2
			(.proposal(remove), [0x02, 0x00, 0x03, 0x00, 0x00, 0x00, 0x02]),
			// no proposals, no path
			(.commit(emptyCommit), [0x03, 0x00, 0x00]),
		]
		for (content, body) in cases {
			let framed = MLS.Framing.FramedContent(
				groupID: Data([0xAA, 0xBB]),
				epoch: 3,
				sender: .member(MLS.LeafIndex(value: 1)),
				authenticatedData: Data([0xCC]),
				content: content)
			let expected = Self.header + Data(body)
			#expect(try framed.mlsEncoded() == expected)
			#expect(
				try MLS.Framing.FramedContent<Proposal, Commit>(
					mlsEncoded: expected)
					== framed)
		}
	}
}
