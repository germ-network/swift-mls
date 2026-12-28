import Foundation
import MLSCodec
import MLSCrypto
import Testing

@testable import MLSProfileRFC9420

@Suite("Committing with the wrong signing key")
struct WrongSigningKeyTests {
	static let provider = ConstructedRejectionTests.provider

	@Test("commit with another member's signing key is rejected, not forked")
	func committingWithMismatchedSigningKeyRejected() throws {
		let provider = Self.provider
		var t = try TrioFixture.trio()
		#expect(throws: MLS.CryptoError.self) {
			_ = try t.bobView.commit(
				provider, proposals: [], signingKey: t.alice.signingKey,
				randomness: .generate(provider), lifetimeCheck: .unchecked)
		}
	}
}
