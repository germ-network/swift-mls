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

// The handshake state machine expressed in types. The
// `Transition`/`PendingCommit` foundation (the interleaved-consumption fix); the
// public two-step entry point for a public-framed commit is `validating(commit:)`
// (see `CommitProcessing.swift`), and for a join `Group.joining` → `PendingJoin`
// (see `Group.swift`).

// The getters below are `@inline(never)` so that a value read from a
// consume-once type stays valid after the type is consumed. With a stored
// property or an inlined getter, `-O` can turn the read into a borrow that
// outlives the value (swiftlang/swift#94755, fixed by swiftlang/swift#94112).
// germ-network/swift-mls#175 tracks restoring the stored properties.

extension MLS.RFC9420 {
	/// The result of advancing the group: the live `group` to adopt and the
	/// `output` to act on. `snapshot()` computes the persisted form on demand.
	/// The three are obtainable only together, which keeps outputs from
	/// separating from the state that must be persisted with them.
	///
	/// Copyable when `Output` is, as `CommitEffects` and `JoinEffects` are: read
	/// `group` and `output` directly. For a `~Copyable` `Output`, read `group`
	/// first, then move the output out with `takeOutput()`, which consumes the
	/// transition.
	public struct Transition<Output: ~Copyable & Sendable>: ~Copyable, Sendable {
		/// The state to adopt. Adopting it and persisting `snapshot()` together
		/// is a MUST-level contract (D17 §3) — the type cannot force it.
		@inline(never) public var group: Group { storedGroup }
		private let storedGroup: Group
		private let storedOutput: Output

		init(group: Group, output: consuming Output) {
			self.storedGroup = group
			self.storedOutput = output
		}

		/// The persisted form, computed on demand. Persist it atomically with
		/// adopting `group`.
		public func snapshot() throws -> Group.Snapshot {
			try storedGroup.makeSnapshot()
		}

		/// Consume the transition, handing back its output
		///
		/// The only access to a `~Copyable` `Output`. For a `Copyable` one,
		/// reading `output` is equivalent.
		public consuming func takeOutput() -> Output {
			storedOutput
		}
	}

	/// Result of a successful join, the analogue to `CommitEffects`:
	/// the joiner's own leaf, the Welcome's `signer`, and the
	/// group roster it just entered.
	public struct JoinEffects: Sendable, Equatable {
		public let myLeafIndex: MLS.LeafIndex
		public let signer: MLS.LeafIndex
		public let roster: [RosterEntry]
	}

	/// A validated but not-yet-adopted join (slice 4c) — the join twin of
	/// `PendingCommit`. `joining` performs the full RFC 9420 §12.4.3.1 Welcome
	/// validation and builds the group, but hands it back through this seam so the
	/// application (the Authentication Service) can adjudicate `roster` — the
	/// credentials it is about to trust — and the `signer` before adopting it with
	/// `apply()`. `context` and `myLeafIndex` are exposed for the checks the app
	/// must make at this point but the library cannot: RFC 9420 §12.4.3.1's
	/// caller-side "verify `group_id` is unique among the groups this client is in"
	/// (read `context.groupID`), and excluding the joiner's own leaf from AS
	/// validation / reading `signer` relative to itself.
	///
	/// `consumedKeyPackage` is the reference of the one-time KeyPackage this join
	/// used. The KeyPackage's private halves are app-held state (never on the
	/// wire); a KeyPackage is single-use (RFC 9420 §10/§16.8: SHOULD NOT be reused,
	/// last-resort excepted), and D17 §2 L5 makes deletion a MUST for this
	/// library's apps — so this is reported **whether or not the app applies**, and
	/// an app that declines the join must still delete it. (A `joining` that
	/// *throws* reports nothing; the app holds the KeyPackage and decides whether
	/// to burn it on a validation failure.)
	public struct PendingJoin: ~Copyable, Sendable {
		@inline(never) public var roster: [RosterEntry] { storedRoster }
		public let signer: MLS.LeafIndex
		@inline(never) public var consumedKeyPackage: MLS.HashReference {
			storedConsumedKeyPackage
		}
		/// The joined group's context — `groupID`, `epoch`, `cipherSuite` — for the
		/// caller-side checks above, before `apply()`.
		@inline(never) public var context: GroupContext { storedContext }
		/// The joiner's own leaf in the group it is about to enter.
		public let myLeafIndex: MLS.LeafIndex
		// The fully-validated joined group. Internal: a `PendingJoin` is produced
		// only by `joining`, never constructed by a caller.
		let group: Group
		private let storedRoster: [RosterEntry]
		private let storedConsumedKeyPackage: MLS.HashReference
		private let storedContext: GroupContext

		init(
			roster: [RosterEntry], signer: MLS.LeafIndex,
			consumedKeyPackage: MLS.HashReference, context: GroupContext,
			myLeafIndex: MLS.LeafIndex, group: Group
		) {
			self.storedRoster = roster
			self.signer = signer
			self.storedConsumedKeyPackage = consumedKeyPackage
			self.storedContext = context
			self.myLeafIndex = myLeafIndex
			self.group = group
		}

		/// Adopt the join. No `onto:`: a join has no live group to compose onto —
		/// `joining` built the whole group already, and this hands it back with the
		/// `JoinEffects`. Non-throwing: all validation happened at `joining`.
		public consuming func apply() -> Transition<JoinEffects> {
			Transition(
				group: group,
				output: JoinEffects(
					myLeafIndex: myLeafIndex, signer: signer,
					roster: storedRoster))
		}
	}

	/// The result of `validate(decryptingCommit:)`
	public enum CommitValidation: ~Copyable, Sendable {
		/// Authentic **and** valid: adjudicate `effects`, then `apply(onto:)` the
		/// same group.
		case pending(PendingCommit)
		/// Authentic (framing AEAD + signature) but **not** a valid commit — bad
		/// confirmation tag, an invalid proposal list, and so on. There is nothing
		/// to apply, but the consumption is kept (a replay is rejected). Unlike a
		/// commit the app *declines* to apply, a rejection is not the app's choice;
		/// it is committer misbehaviour the application (RFC 9420 §5.3.1's
		/// Authentication Service) may act on.
		case rejected(CommitRejection)
		case unresolved(UnresolvedCommit)
	}

	struct OpenedCommit: Sendable {
		let content: AuthenticatedContent
		let lifetimeCheck: LifetimeCheck
	}

	public struct UnresolvedCommit: Sendable {
		public let missingProposals: Set<MLS.HashReference>
		public let preSharedKeyFailures: [MLS.PreSharedKeyFailure]
		public let sender: MLS.LeafIndex
		public var epoch: UInt64 { content.content.epoch }
		let content: AuthenticatedContent
		let base: GroupContext
		let lifetimeCheck: LifetimeCheck
	}

	/// A commit this member has framed and signed, but not yet transmitted.
	///
	/// **Persist the group before transmitting `message`**: a private commit has
	/// spent the next generation of this member's handshake ratchet in the OLD
	/// epoch, and a crash must not let it be reused (RFC 9420 §9.1). The epoch
	/// advance is `pending`, applied only once the Delivery Service affirms this
	/// commit over any competitor — exactly as a receiver applies one (`staleBase`
	/// if a competing commit landed first). `welcome` is transmitted to the added
	/// members at that same moment.
	///
	/// Scope: `pending` is held in memory, not persisted with the group (a
	/// persisted pending slot is a later change — the interop server carries the
	/// only such slot today). So persisting the group makes the spent generation
	/// reuse-safe across a crash, but recovering the *epoch advance* across a
	/// crash between transmit and affirmation still needs that slot — a crash
	/// there leaves the committer at the old epoch with no in-hand `pending`.
	public struct SentCommit: ~Copyable, Sendable {
		@inline(never) public var message: MLS.RFC9420.Message { storedMessage }
		/// Present iff the commit added members — sent to them once the commit is
		/// affirmed and `pending` is applied.
		@inline(never) public var welcome: MLS.RFC9420.Welcome? { storedWelcome }
		public let pending: PendingCommit
		private let storedMessage: MLS.RFC9420.Message
		private let storedWelcome: MLS.RFC9420.Welcome?

		init(
			message: MLS.RFC9420.Message, welcome: MLS.RFC9420.Welcome?,
			pending: consuming PendingCommit
		) {
			self.storedMessage = message
			self.storedWelcome = welcome
			self.pending = pending
		}

		/// Consume the `SentCommit` and hand back its `pending` epoch advance —
		/// the supported way to move the `~Copyable` `PendingCommit` out to
		/// `apply` it across a module boundary. Read `message` / `welcome` (both
		/// `Copyable`) first; this consumes the value.
		public consuming func takePending() -> PendingCommit {
			pending
		}
	}

	/// A proposal this member has framed and signed, but not yet transmitted.
	///
	/// Persist the group before transmitting `message`. Insert `verified` into this
	/// member's own `ProposalStore`, so it can process a commit that references the
	/// proposal. A member can't decrypt its own `PrivateMessage`, so `verified`
	/// can't be recovered from `message` later.
	public struct SentProposal: Sendable {
		public let message: MLS.RFC9420.Message
		public let ref: MLS.HashReference
		public let verified: MLS.RFC9420.VerifiedProposal
	}

	/// Step 2 of a handshake: a validated epoch **delta**, never a successor
	/// `Group`. `apply(onto:)` composes it onto the *live* group the
	/// application has kept operating on, taking that group's (more-consumed)
	/// retained message-secret stores — so consumption made while the commit
	/// was pending is never rolled back (D17 §4). Non-copyable, and
	/// `apply` is `consuming`: a pending applies at most once, and applying it
	/// onto a group that has moved past its base throws `staleBase` rather than
	/// forking.
	///
	/// The delta fields are `internal`: a `PendingCommit` is produced only by
	/// the library's receive (`validating`) and send (`commit`)
	/// paths, never constructed by a caller.
	public struct PendingCommit: ~Copyable, Sendable {
		@inline(never) public var effects: CommitEffects { storedEffects }
		private let storedEffects: CommitEffects
		let delta: MLS.GroupEngine.EpochDelta<EngineProjection>
		/// The opened private commit this was validated from, kept so it can be
		/// archived. `nil` for a commit this member sent and for a public one.
		let opened: OpenedCommit?

		/// The **entire** `GroupContext` this delta was validated against;
		/// `apply(onto:)` requires `live.context == base` (D17 §4).
		@inline(never) public var base: GroupContext { delta.base }

		// `newContext` and `newTree` are the delta's **public** half: the
		// `GroupContext` and ratchet tree this commit *will install if applied* —
		// provisional, not group state until `apply(onto:)`. Both are public wire
		// data the committer transmits anyway (the `ratchet_tree` extension /
		// GroupInfo). `newContext` is inspectable before adopting — the strongest
		// form of the "inspect before apply" seam the effects begin; the tree is
		// exposed as its encoding, `encodedRatchetTree()`. The rest of
		// the delta (epoch secrets, installed keys, message store, exporter tree,
		// resumption PSK) is secret and stays internal.
		@inline(never) public var newContext: GroupContext { delta.newContext }
		@inline(never) package var newTree: MLS.RFC9420.RatchetTree { delta.newTree }

		/// The TLS-encoded `optional<Node> ratchet_tree<V>` of the tree this
		/// commit will install, for delivery out of band: pass it to
		/// `Group.joining(_:welcome:credentials:externalTree:psk:)`.
		public func encodedRatchetTree() throws -> Data {
			try newTree.encodedRatchetTree()
		}

		/// Whether this commit removes the local membership. If so the commit is an
		/// **eviction**: `apply` is terminal — the epoch does not
		/// advance (the delta is empty), the group is returned unchanged with its
		/// consumption, and the `membershipRemoved` effects tell the app to tear
		/// down.
		var removesMember: Bool { delta.removesMember }

		init(
			_ validated: consuming MLS.GroupEngine.ValidatedCommit<EngineProjection>,
			opened: OpenedCommit? = nil
		) {
			self.storedEffects = validated.effects
			self.delta = validated.takeDelta()
			self.opened = opened
		}

		/// Compose the epoch advance onto `live` (D17 §4). The new-epoch state
		/// comes from the delta; the retained **old**-epoch message-secret
		/// stores and resumption PSKs come from `live` (more consumed than at
		/// validation); `pendingUpdate` is cleared by the epoch advance;
		/// retention pruning runs on the composed result. Throws `staleBase`
		/// unless `live.context == base`, and `membershipMismatch` if `live`
		/// belongs to a different local client than the one that validated this
		/// commit.
		public consuming func apply(onto live: Group) throws
			-> Transition<CommitEffects>
		{
			let (coreState, membership) = try delta.apply(
				onto: live.core.state, membership: live.membership)
			var result = live
			result.core.state = coreState
			result.membership = membership
			return Transition(group: result, output: storedEffects)
		}
	}
}

extension MLS.RFC9420.Transition: Copyable where Output: Copyable {}

extension MLS.RFC9420.Transition where Output: Copyable {
	/// What to act on once `group` is adopted.
	@inline(never) public var output: Output { storedOutput }
}
