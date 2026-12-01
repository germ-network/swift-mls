import MLSCodec
import MLSTreeMath

extension MLS {
	/// One member of a group as a join presents it: its leaf and the
	/// credential and signature key it is bound to. Both the roster an
	/// application adjudicates before adopting a join (§5.3.1) and the roster
	/// it holds after are lists of these.
	public struct RosterEntry: Sendable, Equatable {
		public let leaf: MLS.LeafIndex
		public let presentation: CredentialPresentation

		package init(leaf: MLS.LeafIndex, presentation: CredentialPresentation) {
			self.leaf = leaf
			self.presentation = presentation
		}
	}
}
