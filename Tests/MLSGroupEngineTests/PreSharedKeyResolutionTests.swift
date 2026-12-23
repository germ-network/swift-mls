import MLSVocabulary
import Testing

@testable import MLSGroupEngine

@Suite("Pre-shared key resolution")
struct PreSharedKeyResolutionTests {
	@Test(
		"a commit that removes every local member validates when its PSK is unavailable",
		.disabled("skeleton"))
	func aCommitThatRemovesEveryLocalMemberValidatesWhenItsPSKIsUnavailable() throws {}

	@Test(
		"an unusable resumption PSK is reported before any external PSK is asked for",
		.disabled("skeleton"))
	func anUnusableResumptionPSKIsReportedBeforeAnyExternalPSKIsAskedFor() throws {}

	@Test("a missing path is reported before any PSK is asked for", .disabled("skeleton"))
	func aMissingPathIsReportedBeforeAnyPSKIsAskedFor() throws {}

	@Test("a ReInit is reported before any PSK is asked for", .disabled("skeleton"))
	func aReInitIsReportedBeforeAnyPSKIsAskedFor() throws {}

	@Test(
		"every external PSK is asked for when the first is unavailable",
		.disabled("skeleton"))
	func everyExternalPSKIsAskedForWhenTheFirstIsUnavailable() throws {}

	@Test("external and resumption PSKs resolve in proposal order", .disabled("skeleton"))
	func externalAndResumptionPSKsResolveInProposalOrder() throws {}
}
