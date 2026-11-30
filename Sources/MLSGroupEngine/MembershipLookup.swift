import MLSCodec
import MLSTreeMath
import MLSVocabulary

extension [MLS.Membership] {
	/// Throws `ambiguousMembership` unless some membership occupies `leaf`.
	package func requireMember(occupying leaf: MLS.LeafIndex) throws {
		guard contains(where: { $0.leafIndex == leaf }) else {
			throw MLS.GroupError.ambiguousMembership(count: count)
		}
	}

	/// The sole membership's index; throws `ambiguousMembership` unless there
	/// is exactly one.
	package func soleIndex() throws -> Int {
		guard count == 1 else {
			throw MLS.GroupError.ambiguousMembership(count: count)
		}
		return 0
	}

	/// The index of the membership occupying `leaf`; throws
	/// `ambiguousMembership` if none does.
	package func index(occupying leaf: MLS.LeafIndex) throws -> Int {
		guard let index = firstIndex(where: { $0.leafIndex == leaf }) else {
			throw MLS.GroupError.ambiguousMembership(count: count)
		}
		return index
	}
}
