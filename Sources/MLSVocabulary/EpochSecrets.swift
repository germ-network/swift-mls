import Foundation
import MLSCodec
import MLSKeySchedule
import SecretBytes

extension MLS {
	/// The subset of an epoch's key-schedule fan-out a group retains between
	/// operations. `MLS.KeySchedule.Epoch` stays a pure, complete fan-out;
	/// retention is decided here, and RFC 9420 §9.2 is why: "As soon as a
	/// group member consumes a value, they MUST immediately delete (all
	/// representations of) that value."
	///
	/// **"Not retained" is the honest claim — not "deleted".** The retained
	/// fields below are held in zeroizing storage (`SecretBytes`), so *these*
	/// scrub on release; but dropping a field means releasing its zeroizing
	/// buffer, and the full `Epoch` may still live on as a local while the
	/// operation that derived it finishes (and value-type copies, spills, and
	/// decode-time transients are outside what any buffer-scrub reaches).
	/// Erasure timing is a best-effort concern with an unprovable ceiling; see
	/// `SECURITY.md`.
	///
	/// What is dropped, and why it is safe:
	/// - `joinerSecret`, `welcomeSecret`: consumed by Welcome processing —
	///   the §9.2 MUST applies directly.
	/// - `confirmationKey`: consumed once the epoch-establishing
	///   confirmation tag is verified. Later commits are checked with the
	///   *next* epoch's key, and a committer computes its tag from the new
	///   epoch it just derived — nothing reads a retained confirmation key.
	/// - `externalSecret`, `externalPublicKey`: only power external
	///   commits, which every group here rejects. Unconsumed, so dropping
	///   them is a choice, not a §9.2 mandate — retaining key material for a
	///   rejected feature is pointless risk. Foreclosed by this drop: a
	///   standalone "export GroupInfo for the current epoch" API, which would
	///   need both. A committer that needs them captures them from the full
	///   `Epoch` at derivation time.
	/// - `resumptionPsk`: retained separately, keyed by epoch — its single
	///   retained representation, bounded by `RetentionPolicy`.
	///
	/// What is retained, and why: `initSecret` is unconsumed until the
	/// next commit's `advance`; `membershipKey` verifies every incoming
	/// `PublicMessage` this epoch; `exporterSecret` backs the exporter
	/// for the epoch's lifetime; `epochAuthenticator` is the value RFC
	/// 9420 exposes to applications. `senderDataSecret` and
	/// `encryptionSecret` live in the per-epoch message-secret store, where
	/// they are consumed per §9.2's own schedule, which a flat retained field
	/// could never express.
	public struct EpochSecrets: Sendable {
		public let initSecret: SecretBytes
		public let exporterSecret: SecretBytes
		/// `Data`, not `SecretBytes`: RFC 9420 §8.7's public out-of-band
		/// authenticator, read and compared by applications — see
		/// `MLS.KeySchedule.Epoch`. Non-confidential (§8.7: it is designed for
		/// out-of-band comparison to detect impersonation), so it is persisted
		/// as a plain byte string.
		public let epochAuthenticator: Data
		public let membershipKey: SecretBytes

		/// The §11 creation path: an epoch-0 fan-out has no joiner or
		/// welcome secret to drop in the first place.
		package init(retaining fanOut: MLS.KeySchedule.EpochFanOut) {
			self.initSecret = fanOut.initSecret
			self.exporterSecret = fanOut.exporterSecret
			self.epochAuthenticator = fanOut.epochAuthenticator
			self.membershipKey = fanOut.membershipKey
		}

		package init(retaining epoch: MLS.KeySchedule.Epoch) {
			self.initSecret = epoch.initSecret
			self.exporterSecret = epoch.exporterSecret
			self.epochAuthenticator = epoch.epochAuthenticator
			self.membershipKey = epoch.membershipKey
		}

		/// Restores the four retained fields verbatim from persisted state.
		/// Separate from the `init(retaining:)` derivation paths, because restore
		/// has the already-retained values, not a fan-out to select from.
		package init(
			restoringInitSecret initSecret: SecretBytes, exporterSecret: SecretBytes,
			epochAuthenticator: Data, membershipKey: SecretBytes
		) {
			self.initSecret = initSecret
			self.exporterSecret = exporterSecret
			self.epochAuthenticator = epochAuthenticator
			self.membershipKey = membershipKey
		}
	}
}
