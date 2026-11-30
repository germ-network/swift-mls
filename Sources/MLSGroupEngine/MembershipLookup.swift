import MLSCodec
import MLSTreeMath
import MLSVocabulary

extension [MLS.Membership] {
	/// Throws `ambiguousMembership` unless some membership occupies `leaf`.
	package func requireMember(occupying leaf: MLS.LeafIndex) throws {
		fatalError("unimplemented")
	}

	/// The sole membership's index; throws `ambiguousMembership` unless there
	/// is exactly one.
	package func soleIndex() throws -> Int {
		fatalError("unimplemented")
	}

	/// The index of the membership occupying `leaf`; throws
	/// `ambiguousMembership` if none does.
	package func index(occupying leaf: MLS.LeafIndex) throws -> Int {
		fatalError("unimplemented")
	}
}
