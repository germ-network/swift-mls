import MLSCodec
import MLSGroupEngine
import MLSTreeMath
import MLSVocabulary
import Testing

/// Local-membership lookups.
@Suite struct MembershipLookupTests {
	private func membership(at leaf: UInt32) -> MLS.Membership {
		MLS.Membership(leafIndex: MLS.LeafIndex(value: leaf), secretKeys: [:])
	}

	/// A leaf no local membership occupies is rejected.
	@Test
	func requireMemberRejectsForeignLeaf() throws {
		let memberships = [membership(at: 1), membership(at: 4)]
		try memberships.requireMember(occupying: MLS.LeafIndex(value: 1))
		try memberships.requireMember(occupying: MLS.LeafIndex(value: 4))

		#expect(throws: MLS.GroupError.ambiguousMembership(count: 2)) {
			try memberships.requireMember(occupying: MLS.LeafIndex(value: 2))
		}

		let empty: [MLS.Membership] = []
		#expect(throws: MLS.GroupError.ambiguousMembership(count: 0)) {
			try empty.requireMember(occupying: MLS.LeafIndex(value: 0))
		}
	}

	/// The sole membership resolves only when there is exactly one.
	@Test
	func soleMembershipIndexIsAmbiguousUnlessExactlyOne() throws {
		let empty: [MLS.Membership] = []
		#expect(throws: MLS.GroupError.ambiguousMembership(count: 0)) {
			_ = try empty.soleIndex()
		}

		let single = [membership(at: 3)]
		#expect(try single.soleIndex() == 0)

		let pair = [membership(at: 1), membership(at: 3)]
		#expect(throws: MLS.GroupError.ambiguousMembership(count: 2)) {
			_ = try pair.soleIndex()
		}

		let triple = [membership(at: 0), membership(at: 1), membership(at: 2)]
		#expect(throws: MLS.GroupError.ambiguousMembership(count: 3)) {
			_ = try triple.soleIndex()
		}
	}

	/// The lookup returns the index of the membership on that leaf.
	@Test
	func membershipIndexFindsOccupyingMembership() throws {
		let memberships = [membership(at: 5), membership(at: 2), membership(at: 9)]
		#expect(try memberships.index(occupying: MLS.LeafIndex(value: 5)) == 0)
		#expect(try memberships.index(occupying: MLS.LeafIndex(value: 2)) == 1)
		#expect(try memberships.index(occupying: MLS.LeafIndex(value: 9)) == 2)

		#expect(throws: MLS.GroupError.ambiguousMembership(count: 3)) {
			_ = try memberships.index(occupying: MLS.LeafIndex(value: 0))
		}

		let empty: [MLS.Membership] = []
		#expect(throws: MLS.GroupError.ambiguousMembership(count: 0)) {
			_ = try empty.index(occupying: MLS.LeafIndex(value: 5))
		}
	}
}
