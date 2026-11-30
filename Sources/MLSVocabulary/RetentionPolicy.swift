import MLSCodec

extension MLS {
	/// How much per-epoch history a group keeps. Retention is enforced
	/// whenever an epoch advances and immediately when the policy itself is
	/// changed.
	public struct RetentionPolicy: Sendable {
		/// Resumption PSKs are kept for the current epoch plus this many
		/// past epochs — depth 3 at epoch N retains `{N-3 ... N}`, so a
		/// commit can reference a resumption PSK at most 3 epochs back.
		/// Depth 0 keeps only the current epoch's.
		///
		/// The default matches mls-rs (`DEFAULT_EPOCH_RETENTION_LIMIT = 3`
		/// prior epoch records beside the live group). The official
		/// passive-client vectors constrain this only weakly: every
		/// resumption reference in `passive-client-handling-commit.json`
		/// is to the immediately preceding epoch, and
		/// `passive-client-random.json` carries no PSKs at all — so 3 is
		/// peer parity, not an empirically validated bound. RFC 9420 §9.2
		/// governs *unconsumed* values here: "Members MAY keep unconsumed
		/// values around for some reasonable amount of time" — a bound is
		/// hygiene under that MAY, and the MUST-delete applies only once a
		/// PSK is consumed.
		public var resumptionPskDepth: Int

		/// Past epochs whose *message* secrets stay decryptable — the
		/// cross-epoch out-of-order window. 0 = current epoch only.
		/// RFC 9420 §15.3 makes all three message-secret bounds
		/// application policy; these defaults are deliberately modest.
		public var messageSecretsDepth: Int
		/// §15.3's "maximum number of steps... move the ratchet forward"
		/// — checked BEFORE any derivation loop, because the RFC's own
		/// DoS is a forged generation of 0xffffffff.
		public var maxForwardJump: Int
		/// §15.3's cap on retained unconsumed key/nonce pairs, per
		/// sender chain.
		public var maxSkippedKeysPerSender: Int

		public init(
			resumptionPskDepth: Int = 3, messageSecretsDepth: Int = 1,
			maxForwardJump: Int = 1_000, maxSkippedKeysPerSender: Int = 1_024
		) {
			self.resumptionPskDepth = max(0, resumptionPskDepth)
			self.messageSecretsDepth = max(0, messageSecretsDepth)
			self.maxForwardJump = max(0, maxForwardJump)
			self.maxSkippedKeysPerSender = max(0, maxSkippedKeysPerSender)
		}
	}
}
