import MLSCodec
import MLSTreeMath

extension MLS {
	/// An authentically framed but invalid handshake message: a commit, or a
	/// proposal in a profile that reports rejected proposals this way.
	/// `sender` is a leaf in `epoch`'s roster (not the current tree); `reason`
	/// is the validation error that rejected it — the thrown error itself (a `GroupError`, `FramingError`, …),
	/// so an app can pattern-match known cases (`Error` refines `Sendable`).
	public struct CommitRejection: Sendable {
		public let sender: MLS.LeafIndex
		public let epoch: UInt64
		public let reason: any Error

		package init(sender: MLS.LeafIndex, epoch: UInt64, reason: any Error) {
			self.sender = sender
			self.epoch = epoch
			self.reason = reason
		}
	}
}
