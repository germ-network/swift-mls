import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSGroupEngine
import MLSKeySchedule
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes

extension MLS.RFC9420 {
	/// A proposal a member has seen by reference this epoch, with the
	/// sender who framed it — an `Update`'s effect depends on who sent it,
	/// so the sender travels with the proposal, not beside it.
	///
	/// The synthesized memberwise init is not `public` (Swift never
	/// promotes it to the type's own access level automatically), and
	/// that is deliberate: the only way to produce a `StoredProposal` from
	/// outside this module is `ProposalStore.insert`, which derives
	/// proposal, sender, and the ref that keys them from one
	/// `VerifiedProposal` — see that type's doc comment. The one narrow
	/// exception is `Group.insertMigratedOwnUpdate` (`@_spi(Migration)`),
	/// which restores a member's own outstanding Update proposal after a
	/// migration that kept it without the signed framing bytes `insert`
	/// needs — see that method's doc comment for what it checks instead.
	public struct StoredProposal: Sendable {
		public var proposal: Proposal
		public var sender: MLS.Sender
		/// The epoch and group the proposal was framed in. Checked against the
		/// committing/processing context at by-reference resolution, so a
		/// stale-epoch (or foreign-group) reference cannot be applied — the
		/// `sender` leaf index only names the right member within `epoch`, and a
		/// later epoch may have reused it.
		public var epoch: UInt64
		public var groupID: Data
		/// An Update's leaf secret, when `@_spi(Migration)
		/// Group.insertMigratedOwnUpdate` was given one directly rather than
		/// finding it already in the group's `pendingUpdate` — not `public`,
		/// so no API reads a member's own secret out of the store this way.
		/// `installKeysForMembership` falls back to it only when no
		/// group-held pending pair covers the leaf a commit installs.
		var migratedLeafSecret: MLS.HpkeSecretKey? = nil
	}

	/// A proposal whose framing has been authenticated — the capability
	/// `ProposalStore.insert` requires, so an unverified proposal cannot enter
	/// the store. Minted only two ways, both of which check the framing
	/// signature (and, for public framing, the membership tag) against the
	/// sender's current leaf key: `Group.verifying(proposal:)` for a
	/// `PublicMessage`, and `unprotect` for a `PrivateMessage`. The `init` is
	/// not `public`, so a caller cannot fabricate one from raw bytes — the same
	/// unrepresentable-by-construction technique `StoredProposal` uses.
	/// `Group.insertMigratedOwnUpdate` (`@_spi(Migration)`) is the one place a
	/// `StoredProposal` enters the store without a `VerifiedProposal` behind
	/// it at all — see that method's doc comment for what stands in instead.
	public struct VerifiedProposal: Sendable {
		/// The authenticated frame. Deliberately not `public`: exposing the raw
		/// `AuthenticatedContent` would let a caller extract and re-wrap it, and
		/// the read-only accessors below give an app everything it needs to
		/// apply policy. **Do not make this type (or `StoredProposal`)
		/// `Decodable`/`MLSCodable`** — a synthesized `init(from:)` is a public,
		/// byte-level constructor with no verification, which reopens the gate.
		/// To persist a pending proposal, keep the raw `PublicMessage` bytes and
		/// re-run `verify` on restore.
		let content: AuthenticatedContent
		init(verified content: AuthenticatedContent) { self.content = content }

		/// The proposal, for an app inspecting it before it is committed.
		public var proposal: MLS.RFC9420.Proposal? {
			guard case .proposal(let proposal) = content.content.content else {
				return nil
			}
			return proposal
		}
		/// The authenticated framer (a member of the group at `epoch`).
		public var sender: MLS.Sender { content.content.sender }
		/// The epoch whose roster `sender` indexes, and whose key authenticated
		/// the framing — the two are only consistent within this epoch.
		public var epoch: UInt64 { content.content.epoch }
		/// The group the proposal was framed in.
		public var groupID: Data { content.content.groupID }
	}

	/// A commit whose framing has been authenticated — the capability the
	/// commit-processing core (`validatedDelta`) requires, so an unauthenticated
	/// frame cannot be turned into an epoch delta. Minted only two ways, both of
	/// which check the framing signature (and, for public framing, the
	/// membership tag) against the sender's current leaf key: `validating` for a
	/// `PublicMessage`, and `unprotect` for a `PrivateMessage` (D17 §2.1, M-1).
	///
	/// The commit path's analogue of `VerifiedProposal`, and for the same
	/// reason: an `AuthenticatedContent` is plain wire data — publicly
	/// constructible and `MLSDecodable` — so requiring *that type* would not
	/// prove verification. This type's `init` is not `public`, so a caller
	/// cannot fabricate one from raw bytes. **Do not make it
	/// `Decodable`/`MLSCodable`** — a synthesized `init(from:)` is a public,
	/// byte-level constructor with no verification, which reopens the gate.
	struct VerifiedCommit: ~Copyable {
		/// The authenticated frame. Not `public`: exposing the raw
		/// `AuthenticatedContent` would let a caller extract and re-wrap it.
		let content: AuthenticatedContent
		init(verified content: AuthenticatedContent) { self.content = content }
	}

	/// By-reference proposals, keyed by `ProposalRef`.
	///
	/// **The store is a trust boundary, and `insert` is its gate.** The one
	/// narrow exception is `@_spi(Migration) Group.insertMigratedOwnUpdate`,
	/// which authenticates a member's own outstanding Update proposal a
	/// different way when its signed framing was never retained — see that
	/// method's own doc comment for what it checks instead of the framing
	/// signature below. It reaches `insertMigratedOwnUpdate(_:_:)`, a few
	/// lines down, only after every one of its own checks passes; that helper
	/// is a plain write with no checks of its own beyond refusing to replace
	/// an existing entry — it is not itself a second gate.
	/// `processing` never recomputes a `ProposalRef` against its stored
	/// proposal, and never re-verifies a stored `sender` — it does not need
	/// to, because `insert` accepts only a `VerifiedProposal`, whose framing
	/// signature was already checked against the sender's current leaf key by
	/// `Group.verifying(proposal:)` or `unprotect`. A `StoredProposal`'s `sender`
	/// is therefore the authenticated framer, not a claimed one.
	///
	/// Two things this boundary deliberately does not cover: epoch freshness
	/// (a caller must not store a stale proposal as fresh — retention is the
	/// caller's job), and §5.3.1 credential/identity validation (that a
	/// sender's credential legitimately binds its signature key) — RFC 9420's
	/// Authentication Service, an application responsibility, not the store's.
	///
	/// A `struct` wrapping the dictionary rather than a plain
	/// `[HashReference: StoredProposal]` typealias: `insert` is the only way
	/// in, and it derives the ref, the proposal, and the sender from the SAME
	/// `VerifiedProposal` — so a ref that doesn't match the proposal stored
	/// under it, or a sender that doesn't match how the proposal was framed,
	/// is unrepresentable. The old typealias let a caller assemble those three
	/// independently, which is what made a mismatched (or unverified)
	/// substitution constructible. `insertMigratedOwnUpdate(_:_:)` is the one
	/// exception, reachable only from `@_spi(Migration) Group.insertMigratedOwnUpdate`
	/// — see that method's doc comment for what ties its ref, proposal, and
	/// sender together instead of a `VerifiedProposal`.
	public struct ProposalStore: Sendable {
		private var entries: [MLS.HashReference: StoredProposal] = [:]
		/// Refs written by `insertMigratedOwnUpdate`, so `insert` can tell a
		/// migrated entry apart from an ordinary verified one — see `insert`'s doc
		/// comment. Private to this type; `StoredProposal` itself carries no marker.
		private var migratedRefs: Set<MLS.HashReference> = []

		// swift-format-ignore: UseSynthesizedInitializer -- the synthesized
		// memberwise init is `internal` (its access level follows `entries`,
		// which must stay `private`), which breaks every cross-file default
		// argument of `proposalStore: ProposalStore = ProposalStore()`. This
		// explicit `public init()` is the only way to keep `entries` private
		// while still letting `insert` be the sole way to populate a store.
		public init() {}

		/// Refs and stores an already framing-verified proposal. A
		/// `VerifiedProposal` (from `Group.verifying(proposal:)` or `unprotect`)
		/// carries `.proposal` content by construction; the guard keeps
		/// `notAProposal` as a defensive invariant rather than a live path.
		///
		/// If `ref` names an entry `insertMigratedOwnUpdate` wrote, this does NOT
		/// overwrite it outright (that would silently drop its
		/// `migratedLeafSecret` — see that method's doc comment). Instead: when
		/// the verified proposal's content — `proposal`, `sender`, `epoch`,
		/// `groupID` — matches the stored entry exactly, the migration paired
		/// `ref` correctly, so the existing entry is kept untouched (its
		/// `migratedLeafSecret` survives) and this call is idempotent, like
		/// verified-over-verified. If any field differs, the migrated `(ref,
		/// leafNode)` pairing was wrong — the very thing `insertMigratedOwnUpdate`
		/// cannot check — so this throws `migratedUpdateRefAlreadyStored` rather
		/// than silently repairing it, leaving the existing entry as is. A `ref`
		/// naming an ordinary verified entry is overwritten with identical
		/// content, so re-inserting the same verified proposal stays harmless.
		@discardableResult
		public mutating func insert(
			_ verified: VerifiedProposal, _ provider: any MLS.CipherSuiteProvider
		) throws -> MLS.HashReference {
			let content = verified.content
			guard case .proposal(let proposal) = content.content.content else {
				throw MLS.RFC9420.GroupError.notAProposal
			}
			let ref = try proposalRef(provider, content)
			if migratedRefs.contains(ref), let existing = entries[ref] {
				guard existing.proposal == proposal,
					existing.sender == content.content.sender,
					existing.epoch == content.content.epoch,
					existing.groupID == content.content.groupID
				else {
					throw MLS.RFC9420.GroupError.migratedUpdateRefAlreadyStored
				}
				return ref
			}
			entries[ref] = StoredProposal(
				proposal: proposal, sender: content.content.sender,
				epoch: content.content.epoch, groupID: content.content.groupID)
			return ref
		}

		/// The migration-only insertion path, reachable only from
		/// `@_spi(Migration) Group.insertMigratedOwnUpdate` — every authenticity
		/// check (ownership, freshness, the leaf's own signature, the
		/// possession proof) is that method's job, not
		/// this one's. This is a plain write with exactly one check of its
		/// own: it throws if `ref` already names an entry, verified or
		/// migrated, so a migrated write can never replace one. `ref` is
		/// stored exactly as given, never recomputed — it can't be, without
		/// the framing bytes a migration never retained. A `ref` that
		/// resolves to no entry fails closed: the member who owns this Update
		/// can't process the peer's commit that lands it, and stays stuck at
		/// that epoch (the commit just fails `unknownProposalReference`). A
		/// `ref` that resolves to the WRONG entry (a caller pairing mistake,
		/// not something this method can catch) is not silently misapplied
		/// when a genuine remote peer sends the commit either — that peer
		/// built it from ITS OWN, correct resolution, so this side's tree
		/// hash and confirmation tag stop matching once the wrong proposal is
		/// applied, and processing fails, just not necessarily with that same
		/// named error. If a verified copy of the real proposal is later
		/// `insert`ed into the same store, `insert` refuses it (this method
		/// records `ref` as migrated for that comparison). See
		/// `Group.insertMigratedOwnUpdate`'s own doc comment for the different,
		/// worse risk when a SIBLING local membership is the one committing a
		/// wrongly-paired entry.
		mutating func insertMigratedOwnUpdate(
			_ ref: MLS.HashReference, _ proposal: StoredProposal
		) throws {
			guard entries[ref] == nil else {
				throw MLS.RFC9420.GroupError.migratedUpdateRefAlreadyStored
			}
			entries[ref] = proposal
			migratedRefs.insert(ref)
		}

		public subscript(_ ref: MLS.HashReference) -> StoredProposal? {
			entries[ref]
		}

		public var keys: Dictionary<MLS.HashReference, StoredProposal>.Keys {
			entries.keys
		}

		public var isEmpty: Bool { entries.isEmpty }
		public var count: Int { entries.count }
	}

	/// `ProposalRef = RefHash("MLS 1.0 Proposal Reference",
	/// Encode(AuthenticatedContent))` — over the *framed and authenticated*
	/// proposal, not the bare `Proposal`, which is why a sender storing
	/// proposals must keep the `AuthenticatedContent` it received.
	public static func proposalRef(
		_ provider: any MLS.CipherSuiteProvider, _ content: AuthenticatedContent
	) throws -> MLS.HashReference {
		try MLS.HashReference.compute(
			provider, label: "MLS 1.0 Proposal Reference",
			value: try content.mlsEncoded())
	}
}

extension MLS.RFC9420.Group {
	/// A by-reference proposal must have been framed in the group and epoch of
	/// the commit referencing it. Proposals are epoch-scoped (RFC 9420 §12.4:
	/// a proposal resent in a later epoch is updated to reflect it), and a
	/// `StoredProposal`'s `sender` leaf index only names the right member within
	/// its own epoch — a later epoch may have reused that leaf. Checked at
	/// resolution so a stale (or foreign-group) reference can't be applied even
	/// from a store a caller carried across epochs.
	func requireCurrentContext(_ stored: MLS.RFC9420.StoredProposal) throws {
		guard stored.groupID == context.groupID else {
			throw MLS.RFC9420.GroupError.wrongGroup
		}
		guard stored.epoch == context.epoch else {
			throw MLS.RFC9420.GroupError.referencedProposalWrongEpoch(
				expected: context.epoch, actual: stored.epoch)
		}
	}

	/// Authenticate a `PublicMessage`-framed **proposal** before it enters a
	/// `ProposalStore` — the proposal-side counterpart to
	/// `validating(commit:)`, which is `verifyPublic`'s only other caller. RFC 9420
	/// §6.1: "Recipients of an MLSMessage MUST verify the signature"; §6.2: a
	/// `PublicMessage` recipient "MUST check membership_tag and MUST check that
	/// the FramedContentAuthData is valid." Mirrors the commit path's framing
	/// checks — current epoch, group id, a `.member` sender at a non-blank
	/// leaf, and the framing signature + membership tag under that leaf's
	/// `signature_key`. A private-framed proposal is authenticated by
	/// `unprotect` instead; both mint the `VerifiedProposal` the store
	/// requires, so an unverified proposal can never reach `insert`.
	///
	/// This authenticates the *framing* only — that the message was signed by
	/// the current occupant of the sender's leaf. Validating that the sender's
	/// credential legitimately binds that signature key (and is a valid
	/// successor when a credential is replaced) is RFC 9420 §5.3.1's
	/// Authentication Service: an application responsibility, outside this gate.
	public func verifying(
		_ provider: any MLS.CipherSuiteProvider,
		proposal message: MLS.RFC9420.PublicMessage
	) throws -> MLS.RFC9420.VerifiedProposal {
		guard message.content.epoch == context.epoch else {
			throw MLS.RFC9420.GroupError.wrongEpoch(
				expected: context.epoch, actual: message.content.epoch)
		}
		guard message.content.groupID == context.groupID else {
			throw MLS.RFC9420.GroupError.wrongGroup
		}
		guard case .proposal = message.content.content else {
			throw MLS.RFC9420.GroupError.notAProposal
		}
		guard case .member(let senderIndex) = message.content.sender else {
			throw MLS.RFC9420.GroupError.unsupportedSender
		}
		guard let senderLeafRecord = tree.leaf(at: senderIndex) else {
			throw MLS.RFC9420.GroupError.blankSenderLeaf
		}
		let senderLeaf = try MLS.RFC9420.LeafNode(mlsEncoded: senderLeafRecord.encoded)
		guard
			try MLS.RFC9420.verifyPublic(
				provider, message: message, groupContext: context,
				verificationKey: senderLeaf.signatureKey,
				membershipKey: epoch.membershipKey)
		else {
			throw MLS.CryptoError.signatureVerificationFailed
		}
		return MLS.RFC9420.VerifiedProposal(
			verified: MLS.RFC9420.AuthenticatedContent(
				wireFormat: .publicMessage, content: message.content,
				auth: message.auth))
	}

	/// Framing verification of a `PrivateMessage`-framed proposal (D17): the
	/// private-framing counterpart of `verifying(proposal: PublicMessage)`.
	/// Decrypting the message spends the sender's handshake generation (§9.2), so
	/// this returns a `Transition`: `group` is the post-consumption state to
	/// **adopt** (the consumption lives only there), the `output` is the
	/// `VerifiedProposal` ready for `ProposalStore.insert`. Unlike a commit a
	/// proposal has no deeper validity step here (§12.1 runs at commit time), so
	/// there is no rejected arm — a non-proposal content type is refused on the
	/// cleartext header before decrypting, and once the frame opens this never
	/// throws.
	public func verifying(
		_ provider: any MLS.CipherSuiteProvider,
		proposal message: MLS.RFC9420.PrivateMessage
	) throws -> MLS.RFC9420.Transition<MLS.RFC9420.VerifiedProposal> {
		guard message.contentType == .proposal else {
			throw MLS.RFC9420.GroupError.wrongContentType(message.contentType)
		}
		var group = self
		let opened = try group.openPrivate(provider, message)
		group.commitConsumption(opened.pending)
		return MLS.RFC9420.Transition(
			group: group,
			output: MLS.RFC9420.VerifiedProposal(verified: opened.authenticated))
	}

	/// D17 step 1 (validate) for a `PublicMessage`-framed commit: run RFC 9420
	/// §12.4.2's first framing checks — epoch match, then the membership MAC and
	/// FramedContent signature (§12.4.2's first three bullets) — and derive the
	/// epoch DELTA WITHOUT advancing. Public framing consumes no key, so nothing
	/// is persisted at validation (D17 §1.1). Adjudicate `pending.effects`, then
	/// `pending.apply(onto:)` the group you kept operating on.
	///
	/// **Never mutates `self`** — it returns a `PendingCommit`, and every state
	/// change is deferred to `apply(onto:)`, so a failure anywhere below leaves
	/// the caller's group exactly as it was (§12.4.2: "if the above checks are
	/// successful, consider the new GroupContext as the current state").
	///
	/// `psk` resolves *external* PSK ids. Resumption ids are resolved from
	/// this group's own retained per-epoch history and never reach the
	/// closure.
	///
	/// `lifetimeCheck` opts into §7.3's RECOMMENDED receive-side check of each
	/// Add's KeyPackage leaf (see `LifetimeCheck`). The default `.unchecked`
	/// accepts leaves that expired in transit.
	public func validating(
		_ provider: any MLS.CipherSuiteProvider,
		commit message: MLS.RFC9420.PublicMessage,
		proposals: MLS.RFC9420.ProposalStore,
		psk: (MLS.RFC9420.PreSharedKeyIdentifier) throws -> SecretBytes?,
		lifetimeCheck: MLS.RFC9420.LifetimeCheck = .unchecked
	) throws -> MLS.RFC9420.PendingCommit {
		guard message.content.epoch == context.epoch else {
			throw MLS.RFC9420.GroupError.wrongEpoch(
				expected: context.epoch, actual: message.content.epoch)
		}
		guard message.content.groupID == context.groupID else {
			throw MLS.RFC9420.GroupError.wrongGroup
		}
		// Cheapest framing rejection, before any crypto -- also keeps this
		// error ahead of `verifyPublic`, which refuses application content
		// in a PublicMessage with a different error.
		guard case .commit = message.content.content else {
			throw MLS.RFC9420.GroupError.notACommit
		}
		guard case .member(let senderIndex) = message.content.sender else {
			throw MLS.RFC9420.GroupError.unsupportedSender
		}
		guard let senderLeafRecord = tree.leaf(at: senderIndex) else {
			throw MLS.RFC9420.GroupError.blankSenderLeaf
		}
		let senderLeaf = try MLS.RFC9420.LeafNode(mlsEncoded: senderLeafRecord.encoded)
		guard
			try MLS.RFC9420.verifyPublic(
				provider, message: message, groupContext: context,
				verificationKey: senderLeaf.signatureKey,
				membershipKey: epoch.membershipKey)
		else {
			throw MLS.CryptoError.signatureVerificationFailed
		}
		return try validatedDelta(
			provider,
			commit: MLS.RFC9420.VerifiedCommit(
				verified: MLS.RFC9420.AuthenticatedContent(
					wireFormat: .publicMessage, content: message.content,
					auth: message.auth)),
			proposals: proposals, psk: psk, lifetimeCheck: lifetimeCheck)
	}

	/// D17 step 1 (validate) for a `PrivateMessage`-framed commit. Decrypting the
	/// message spends the sender's handshake generation the moment its AEAD opens
	/// (RFC 9420 §9.2), so this is a `Transition`: `group` is the post-consumption
	/// live state — **adopt it** (apply onto it or a successor, never onto the
	/// pre-call group; the consumption lives only here), and the `output` is a
	/// `CommitValidation`.
	///
	/// The entry **throws only when nothing was consumed** — a non-commit content
	/// type (checked on the cleartext header before decrypting), a failed AEAD or
	/// signature, a replayed or out-of-window generation. Once the frame opens it
	/// never throws: a valid commit is `.pending` (adjudicate, then `apply`), an
	/// authentic-but-invalid one is `.rejected` — either way the consumption is
	/// kept in `group`, so a replay is rejected and §9.2's delete-once-used MUST
	/// holds even when the commit itself is rejected.
	public func validating(
		_ provider: any MLS.CipherSuiteProvider,
		commit message: MLS.RFC9420.PrivateMessage,
		proposals: MLS.RFC9420.ProposalStore,
		psk: (MLS.RFC9420.PreSharedKeyIdentifier) throws -> SecretBytes?,
		lifetimeCheck: MLS.RFC9420.LifetimeCheck = .unchecked
	) throws -> MLS.RFC9420.Transition<MLS.RFC9420.CommitValidation> {
		// Refuse a non-commit before decrypting (content type is in the cleartext
		// header), so this throws with nothing consumed.
		guard message.contentType == .commit else {
			throw MLS.RFC9420.GroupError.wrongContentType(message.contentType)
		}
		var group = self
		let opened = try group.openPrivate(provider, message)
		// AEAD opened: the generation is spent. Commit it now so it survives every
		// arm below, and never throw past this point.
		group.commitConsumption(opened.pending)
		let output: MLS.RFC9420.CommitValidation
		do {
			let pending = try group.validatedDelta(
				provider,
				commit: MLS.RFC9420.VerifiedCommit(verified: opened.authenticated),
				proposals: proposals, psk: psk, lifetimeCheck: lifetimeCheck)
			output = .pending(pending)
		} catch {
			output = .rejected(
				MLS.RFC9420.CommitRejection(
					sender: opened.senderLeaf, epoch: opened.epoch,
					reason: error))
		}
		return MLS.RFC9420.Transition(group: group, output: output)
	}

	/// The commit-processing core, on an *already authenticated* frame —
	/// §12.4.2 from the proposal-validation bullet onward (the framing signature,
	/// its preceding bullet, is already checked by the caller) — producing the
	/// D17 epoch **delta**
	/// (`PendingCommit`) rather than a successor `Group`: it validates and
	/// derives the successor epoch, reading no message-secret state, so
	/// `apply(onto:)` can compose it onto a live group that kept operating
	/// (D17 §2/§4). A `PublicMessage`-framed commit reaches here after its
	/// membership MAC and framing signature are checked; a `PrivateMessage`
	/// one (`unprotect`) after its AEAD and signature are checked. Either way
	/// the frame is trusted on entry, and the epoch/group/member/blank-leaf
	/// checks below still run because the private path does not repeat them.
	///
	/// Assemble the §5.3.1 membership/credential effects a commit had (slice 4b),
	/// shared by receive (`validatedDelta`) and send (`committing`) so both report
	/// the same effects. `epochAdvanced` is `nil` for a full eviction (no member
	/// could derive the new epoch). `committerChange` is the committer's own
	/// path-leaf refresh (`nil` for a pathless commit). A `removed` leaf that
	/// names a local membership also emits `membershipRemoved`.
	func commitMembershipEffects(
		committer: MLS.LeafIndex,
		epochAdvanced: MLS.RFC9420.CommitEffect?,
		added: [(leaf: MLS.LeafIndex, presentation: MLS.RFC9420.CredentialPresentation)],
		updateChanges: [(
			leaf: MLS.LeafIndex, old: MLS.RFC9420.CredentialPresentation,
			new: MLS.RFC9420.CredentialPresentation
		)],
		committerChange: (
			leaf: MLS.LeafIndex, old: MLS.RFC9420.CredentialPresentation,
			new: MLS.RFC9420.CredentialPresentation
		)?,
		removedLeaves: [MLS.LeafIndex],
		localMembershipLeaves: Set<MLS.LeafIndex>,
		appDataUpdates: [MLS.Extensions.AppDataUpdate],
		customProposals: [(type: MLS.RFC9420.ProposalType, body: Data)]
	) -> MLS.RFC9420.CommitEffects {
		MLS.GroupEngine.commitEffects(
			committer: committer, epochAdvanced: epochAdvanced, added: added,
			updateChanges: updateChanges, committerChange: committerChange,
			removedLeaves: removedLeaves, localMembershipLeaves: localMembershipLeaves,
			appDataUpdates: appDataUpdates, customProposals: customProposals)
	}

	/// Internal: the public entries are the `validating(commit:)` overloads,
	/// which compose the returned delta onto the live group via `apply(onto:)`.
	/// Gated on `VerifiedCommit`, not a raw `AuthenticatedContent`, so it cannot
	/// be reached with an unauthenticated frame (D17 §2.1, M-1).
	func validatedDelta(
		_ provider: any MLS.CipherSuiteProvider,
		commit verified: consuming MLS.RFC9420.VerifiedCommit,
		proposals: MLS.RFC9420.ProposalStore,
		psk: (MLS.RFC9420.PreSharedKeyIdentifier) throws -> SecretBytes?,
		lifetimeCheck: MLS.RFC9420.LifetimeCheck = .unchecked
	) throws -> MLS.RFC9420.PendingCommit {
		let message = verified.content
		guard message.content.epoch == context.epoch else {
			throw MLS.RFC9420.GroupError.wrongEpoch(
				expected: context.epoch, actual: message.content.epoch)
		}
		guard message.content.groupID == context.groupID else {
			throw MLS.RFC9420.GroupError.wrongGroup
		}
		guard case .commit(let commit) = message.content.content else {
			throw MLS.RFC9420.GroupError.notACommit
		}
		guard case .member(let senderIndex) = message.content.sender else {
			throw MLS.RFC9420.GroupError.unsupportedSender
		}
		guard tree.leaf(at: senderIndex) != nil else {
			throw MLS.RFC9420.GroupError.blankSenderLeaf
		}

		// Extract frame-bound transcript bytes and confirmation tag before
		// delegating validation and epoch derivation to the group engine.
		let signedContent = MLS.Framing.SignedContent(
			protocolVersion: .mls10, wireFormat: message.wireFormat,
			encodedContent: try message.content.mlsEncoded(),
			encodedGroupContext: nil)
		guard let signature = message.auth.signature else {
			throw MLS.FramingError.signatureRequired
		}
		var signatureWriter = MLS.Writer()
		try signatureWriter.encode(signature)
		let confirmedTranscriptHashInput = try signedContent.confirmedTranscriptHashInput(
			encodedSignature: Data(signatureWriter.bytes))
		guard let confirmationTag = message.auth.confirmationTag else {
			throw MLS.FramingError.confirmationTagMissing
		}

		// Resolve the proposal list in list order. An unresolvable reference
		// is an error, never a skip -- applying a commit with a shorter list
		// than its sender used would silently diverge state.
		var resolved: [MLS.RFC9420.StoredProposal] = []
		for entry in commit.proposals {
			switch entry {
			case .proposal(let proposal):
				// Inline (by-value): framed in this commit, so this epoch.
				resolved.append(
					.init(
						proposal: proposal, sender: message.content.sender,
						epoch: context.epoch, groupID: context.groupID))
			case .reference(let ref):
				guard let stored = proposals[ref] else {
					throw MLS.RFC9420.GroupError.unknownProposalReference
				}
				try requireCurrentContext(stored)
				resolved.append(stored)
			}
		}

		let enginePath = commit.path.map { path in
			(leaf: path.leafNode, nodes: path.nodes.map(\.pathNode))
		}
		let input = MLS.GroupEngine.CommitInput<MLS.RFC9420.EngineProjection>(
			committer: senderIndex,
			proposals: resolved.map { ($0.proposal, $0.sender) },
			path: enginePath,
			confirmedTranscriptHashInput: confirmedTranscriptHashInput,
			confirmationTag: confirmationTag,
			migratedUpdateSecrets: Self.migratedUpdateSecrets(resolved))
		let validated = try core.state.validatedCommit(
			input, memberships: memberships, psk: psk,
			currentTime: lifetimeCheck.unixSeconds, provider: provider)
		return MLS.RFC9420.PendingCommit(validated)
	}

	/// What `applyProposals` hands back: the provisional tree plus the two
	/// index sets that feed key pruning (`blankedNodes`) and copath
	/// exclusion (`addedLeaves`).
	struct AppliedProposals {
		var tree: MLS.RFC9420.RatchetTree
		var blankedNodes: Set<UInt32>
		/// Added members in application order, each with the presentation its
		/// KeyPackage carried (slice 4b's `.added` effect).
		var added: [(leaf: MLS.LeafIndex, presentation: MLS.RFC9420.CredentialPresentation)]
		/// The leaves an Add filled — for copath exclusion at decap.
		var addedLeaves: Set<MLS.LeafIndex> { Set(added.map(\.leaf)) }
	}

	/// The §12.3 application pass, run by the shared engine so `processing`
	/// (receive) and `committing` (construct) land on byte-identical trees
	/// and the same `blankedNodes`/`addedLeaves` sets.
	func applyProposals(
		_ resolved: [MLS.RFC9420.StoredProposal], committer: MLS.LeafIndex
	) throws -> AppliedProposals {
		let applied = try MLS.RFC9420.EngineProjection.applyProposals(
			resolved.map { ($0.proposal, $0.sender) }, committer: committer, to: tree)
		return AppliedProposals(
			tree: applied.tree, blankedNodes: applied.blankedNodes,
			added: applied.added.map {
				(
					leaf: $0.leaf,
					presentation: MLS.RFC9420.CredentialPresentation(
						credential: $0.view.credential,
						signatureKey: $0.view.signatureKey)
				)
			})
	}

	/// The current, pre-commit roster's capabilities and credential types:
	/// the engine's roster over this group's tree. Shared by
	/// `validateProposalList` and, `@_spi(Migration)`, by
	/// `Group.insertMigratedOwnUpdate`'s §7.3 check, which takes its
	/// required capabilities from `context.extensions` where receive takes
	/// them from `provisionalExtensions` (post any GroupContextExtensions
	/// proposal in the SAME resolved list).
	func currentMemberRoster() throws -> (
		byLeaf: [MLS.LeafIndex: MLS.RFC9420.Capabilities],
		credentialTypes: Set<MLS.RFC9420.CredentialType>
	) {
		try MLS.RFC9420.EngineProjection.memberRoster(of: tree)
	}

	/// RFC 9420 §12.2 (list rules) and §12.1 (per-proposal validity), over
	/// the resolved list, judged by the shared engine.
	func validateProposalList(
		_ resolved: [MLS.RFC9420.StoredProposal], committer: MLS.LeafIndex,
		provisionalExtensions: [MLS.RFC9420.Extension],
		currentTime: UInt64?,
		provider: any MLS.CipherSuiteProvider
	) throws -> [(
		leaf: MLS.LeafIndex, old: MLS.RFC9420.CredentialPresentation,
		new: MLS.RFC9420.CredentialPresentation
	)] {
		try MLS.RFC9420.EngineProjection.validateProposalList(
			resolved.map { ($0.proposal, $0.sender) }, committer: committer, tree: tree,
			groupContext: context,
			groupRequirements: try provisionalExtensions.requiredCapabilities(),
			currentTime: currentTime, provider: provider
		).map {
			(
				leaf: $0.leaf,
				old: MLS.RFC9420.CredentialPresentation(
					credential: $0.old.credential,
					signatureKey: $0.old.signatureKey),
				new: MLS.RFC9420.CredentialPresentation(
					credential: $0.new.credential,
					signatureKey: $0.new.signatureKey)
			)
		}
	}

	/// Resumption ids resolve from this group's own retained history;
	/// everything else goes to the caller. A `reinit`/`branch` usage is
	/// rejected outright for the same reason `join` rejects it: those
	/// carry §12.4.3.1 rules that are meaningless without ReInit/branching
	/// support, which this project defers project-wide.
	/// Returns `SecretBytes?` so a resumption PSK never leaves zeroizing
	/// storage: the resumption branch hands back the retained `SecretBytes`
	/// directly, and the external branch's callback is `SecretBytes?` too,
	/// so no PSK secret passes through `Data` on the way in.
	func resolvePsk(
		_ id: MLS.RFC9420.PreSharedKeyIdentifier,
		_ external: (MLS.RFC9420.PreSharedKeyIdentifier) throws -> SecretBytes?
	) throws -> SecretBytes? {
		try core.state.resolvedPsk(for: id, external: external)
	}

	/// RFC 9420 §7.5: forwarder to the shared engine.
	func prunedSecretKeys(
		heldSecretKeys: [UInt32: MLS.HpkeSecretKey], ownLeaf: MLS.LeafIndex,
		blankedNodes: Set<UInt32>, senderIndex: MLS.LeafIndex?, leafCount: MLS.LeafCount
	) -> [UInt32: MLS.HpkeSecretKey] {
		MLS.GroupEngine.prunedSecretKeys(
			heldSecretKeys: heldSecretKeys, ownLeaf: ownLeaf,
			blankedNodes: blankedNodes, senderIndex: senderIndex, leafCount: leafCount)
	}

	/// Resolved Updates that carry a migration-supplied leaf secret
	/// (`@_spi(Migration) Group.insertMigratedOwnUpdate`), keyed by the
	/// leaf's OWN new encryption key — the fallback `installKeysForMembership`
	/// reaches for when no group-held `pendingUpdate` entry covers the leaf a
	/// commit installs. Safe to key by public key alone: `applyProposals`'s
	/// own post-application sweep (`MLS.TreeKEM.TreeError.duplicateEncryptionKey`)
	/// already rejected any commit whose resulting tree has two leaves
	/// sharing an encryption key, before either caller below ever reaches
	/// this — and an Update proposal only ever replaces its own sender's
	/// leaf besides, so a match here is already scoped to the right
	/// membership. Shared by `validatedDelta` (receive) and `committing`
	/// (send, for a SIBLING local membership's Update the committer folds).
	static func migratedUpdateSecrets(
		_ resolved: [MLS.RFC9420.StoredProposal]
	) -> [MLS.HpkePublicKey: MLS.HpkeSecretKey] {
		Dictionary(
			resolved.compactMap { stored -> (MLS.HpkePublicKey, MLS.HpkeSecretKey)? in
				guard case .update(let leafNode) = stored.proposal,
					let secret = stored.migratedLeafSecret
				else { return nil }
				return (leafNode.encryptionKey, secret)
			}, uniquingKeysWith: { first, _ in first })
	}

	/// Decap the committer's path for one local membership, returning that
	/// membership's installed new-epoch keys and derived `commit_secret`.
	func installKeysForMembership(
		_ membership: MLS.RFC9420.Membership,
		path: MLS.RFC9420.UpdatePath,
		provisionalTree: MLS.RFC9420.RatchetTree,
		senderIndex: MLS.LeafIndex,
		provisionalContextEncoded: Data,
		blankedNodes: Set<UInt32>,
		addedLeaves: Set<MLS.LeafIndex>,
		migratedUpdateSecrets: [MLS.HpkePublicKey: MLS.HpkeSecretKey],
		_ provider: any MLS.CipherSuiteProvider
	) throws -> (keys: [UInt32: MLS.HpkeSecretKey], commitSecret: SecretBytes) {
		try core.state.decappedKeys(
			for: membership, pathNodes: path.nodes.map(\.pathNode),
			provisionalTree: provisionalTree, committer: senderIndex,
			provisionalContextEncoded: provisionalContextEncoded,
			blankedNodes: blankedNodes, addedLeaves: addedLeaves,
			migratedUpdateSecrets: migratedUpdateSecrets, provider: provider)
	}

	/// Forwarder to the shared engine's UpdatePath freshness check.
	func checkUpdatePathKeysAreFresh(
		_ keys: [MLS.HpkePublicKey], in tree: MLS.RFC9420.RatchetTree
	) throws {
		try MLS.GroupEngine.checkUpdatePathKeysAreFresh(keys, in: tree)
	}
}
