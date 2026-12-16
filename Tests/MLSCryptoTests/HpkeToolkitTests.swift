import Foundation
import MLSCodec
import MLSVectorSupport
import Testing

@testable import MLSCrypto

@Suite("HPKEProviderToolkit base-mode key schedule")
struct HpkeToolkitTests {
	@Test("derives key and base_nonce matching the cfrg HPKE base-mode vectors")
	func baseModeKeyScheduleMatchesCfrgVectors() throws {
		Issue.record("pending")
	}

	@Test(
		"derives key and base_nonce over an ML-KEM shared secret matching hpke-pq, and opens its first message"
	)
	func baseModeKeyScheduleMatchesHpkePqVector() throws {
		Issue.record("pending")
	}
}
