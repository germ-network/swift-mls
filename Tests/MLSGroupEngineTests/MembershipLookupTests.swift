import Foundation
import MLSCodec
import MLSGroupEngine
import MLSVocabulary
import Testing

/// Local-membership lookups.
@Suite struct MembershipLookupTests {
	/// A leaf no local membership occupies is rejected.
	@Test(.disabled("pending"))
	func requireMemberRejectsForeignLeaf() throws {
		Issue.record("pending")
	}

	/// The sole membership resolves only when there is exactly one.
	@Test(.disabled("pending"))
	func soleMembershipIndexIsAmbiguousUnlessExactlyOne() throws {
		Issue.record("pending")
	}

	/// The lookup returns the index of the membership on that leaf.
	@Test(.disabled("pending"))
	func membershipIndexFindsOccupyingMembership() throws {
		Issue.record("pending")
	}
}
