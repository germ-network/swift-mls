import Foundation
import MLSCodec
import MLSCrypto
import Testing

@testable import MLSProfileRFC9420

/// RFC 9420 §12.3: a receiver adopts a GroupContextExtensions proposal's
/// extensions as the new epoch's, so its key schedule and confirmation tag
/// agree with the committer's.
@Suite struct ReceivedContextExtensionsTests {
	@Test("a received GroupContextExtensions commit installs its extensions")
	func receivedCommitAdoptsProposedExtensions() throws {
		Issue.record("pending")
	}
}
