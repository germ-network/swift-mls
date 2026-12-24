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
		.disabled("unimplemented"), arguments: Profile.allCases)
	func framedContentKnownAnswers(profile: Profile) throws {
		Issue.record("unimplemented")
	}

	@Test(
		"an unknown content type is rejected in framed and private content",
		.disabled("unimplemented"), arguments: Profile.allCases)
	func unknownContentTypeRejected(profile: Profile) throws {
		Issue.record("unimplemented")
	}
}
