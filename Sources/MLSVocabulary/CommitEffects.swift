import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSTreeMath

extension MLS {
	/// A member's identity as this commit presents it (D17 §5.3.1):
	/// the credential plus the `signature_key` it is bound to. Surfaced old→new so
	/// the application — RFC 9420's Authentication Service, an app responsibility
	/// this library never performs itself — can adjudicate a replacement.
	public struct CredentialPresentation: Sendable, Equatable {
		public let credential: MLS.Credential
		public let signatureKey: MLS.SignaturePublicKey

		package init(credential: MLS.Credential, signatureKey: MLS.SignaturePublicKey) {
			self.credential = credential
			self.signatureKey = signatureKey
		}
	}

	/// One effect a commit had, for the application to adjudicate at the seam
	/// between validation and apply (slice 4b surfaces the §5.3.1 membership and
	/// credential effects). Every non-`epochAdvanced` effect is *reported*, never
	/// acted on by the library; validating a credential replacement is the
	/// application's MUST.
	public enum CommitEffect: Sendable, Equatable {
		/// The epoch advanced from `from` to `to`, committed by `committer`.
		/// Absent from a full-eviction commit (no member could derive the epoch).
		case epochAdvanced(from: UInt64, to: UInt64, committer: MLS.LeafIndex)
		/// A member was added at `leaf` with `presentation` (§5.3.1 event 3).
		case added(leaf: MLS.LeafIndex, presentation: CredentialPresentation)
		/// A member's presentation changed — the credential bytes **or** the
		/// `signature_key` differ from the replaced leaf's (§5.3.1 events 4/5).
		/// Firing on a signature-key change with unchanged credential bytes is
		/// broader than §5.3.1's literal "new credential", but §5.3.1 binds the
		/// presented identifiers to the `signature_key`, so a new key is a new
		/// binding the app must validate (this implementation's interpretation).
		case credentialReplaced(
			leaf: MLS.LeafIndex, old: CredentialPresentation,
			new: CredentialPresentation)
		/// A member's leaf was refreshed with its presentation unchanged — an
		/// encryption-key-only rotation (an Update or the committer's own path).
		case updated(leaf: MLS.LeafIndex)
		/// A member was removed from the roster (every removed leaf, local or not).
		case removed(leaf: MLS.LeafIndex)
		/// One of THIS device's local memberships was removed (slice 4b, the D18
		/// per-membership form of D17's `selfRemoved`). Emitted in addition to
		/// `removed` for each removed local leaf. When it names *every* local
		/// membership the commit is a full eviction: the delta is empty and only
		/// **framing-authenticated, not tag-confirmed** (a fully-removed device
		/// cannot derive the new epoch to check the confirmation tag), and the
		/// terminal `apply` records the consumption without advancing — the app
		/// tears the group down on seeing its last membership removed.
		///
		/// `committer` is the commit's sender. On a full eviction it is the only
		/// report of who removed this device, since `epochAdvanced` is absent; like
		/// the rest of that delta it is framing-authenticated, not tag-confirmed.
		/// Reporting it is this implementation's choice, not an RFC 9420 rule.
		case membershipRemoved(leaf: MLS.LeafIndex, committer: MLS.LeafIndex)
		/// A commit carried an `AppDataUpdate` proposal (draft-ietf-mls-extensions
		/// §4.7) — the profile surfaces the envelope for the application to act on;
		/// the library itself makes no state change for it (the §4.7
		/// `app_data_dictionary` mutation is the app/profile's, deferred). One event
		/// per proposal, in proposal-list order.
		case appDataUpdate(MLS.Extensions.AppDataUpdate)
		/// A commit carried a `Proposal.custom` — a non-default proposal type the
		/// receiver opted into via `customProposalTypes`, decoded as
		/// `type ‖ opaque<V>(body)`. Surfaced for the application to interpret;
		/// the library makes no state change for it and does not validate the
		/// body. One event per proposal, in proposal-list order, after the
		/// membership stream (no roster slot, so no §12.3 replay ordering).
		case customProposal(type: MLS.ProposalType, body: Data)
	}

	/// The effects of one commit, in application order — the **complete** record
	/// of which proposals it resolved. There is deliberately no per-proposal
	/// `proposalResolved` effect (issue #32): the events already convey *which*
	/// proposals resolved — each Add/Remove/Update/credential change/AppDataUpdate
	/// is one — and *by whom* — the committer via `epochAdvanced(committer:)`, and
	/// each by-reference proposal's own framer via `VerifiedProposal.sender`,
	/// surfaced at proposal receipt. A per-proposal echo would be a second source
	/// of truth for the same facts, so it is not emitted; future work adding an
	/// effect keeps this the sole record.
	public struct CommitEffects: Sendable, Equatable {
		public let events: [CommitEffect]
		package init(_ events: [CommitEffect]) { self.events = events }
	}
}
