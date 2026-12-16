import Foundation
import Testing

@testable import MLSCrypto

@Suite("SHAKE256 (FIPS 202)")
struct SHAKE256Tests {
	@Test("matches known answers for inputs and outputs straddling the 136-byte rate")
	func matchesKnownAnswersAcrossRateBoundaries() throws {
		// Input/output lengths 0, 1, 135, 136, 137, 272 and >1000 in both
		// directions; expected values from an independent SHAKE256.
		Issue.record("pending")
	}
}
