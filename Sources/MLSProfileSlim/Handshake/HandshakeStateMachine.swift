import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSGroupEngine
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes

// The getters below are `@inline(never)` so that a value read from a
// consume-once type stays valid after the type is consumed. With a stored
// property or an inlined getter, `-O` can turn the read into a borrow that
// outlives the value (swiftlang/swift#94755, fixed by swiftlang/swift#94112).
// germ-network/swift-mls#175 tracks restoring the stored properties.

extension MLS.Slim {
	public typealias CommitRandomness = MLS.CommitRandomness
	public typealias CommitRejection = MLS.CommitRejection

	/// A state advance: the `group` to adopt and persist, and the `output` to
	/// act on.
	///
	/// Copyable when `Output` is, as `CommitEffects` is: read `group` and
	/// `output` directly. For a `~Copyable` `Output`, read `group` first, then
	/// move the output out with `takeOutput()`, which consumes the transition.
	public struct Transition<Output: ~Copyable & Sendable>: ~Copyable, Sendable {
		@inline(never) public var group: Group { storedGroup }
		private let storedGroup: Group
		private let storedOutput: Output

		init(group: Group, output: consuming Output) {
			self.storedGroup = group
			self.storedOutput = output
		}

		/// Consumes the transition and returns its output, the only access to a
		/// `~Copyable` `Output`.
		public consuming func takeOutput() -> Output {
			storedOutput
		}
	}

	/// A commit this member has framed and signed, but not yet transmitted.
	/// Persist the group before transmitting `message` and `carrier`: a private
	/// commit has spent one of its handshake generations. Apply `pending` once
	/// the Delivery Service affirms the commit.
	public struct SentCommit: ~Copyable, Sendable {
		@inline(never) public var message: Message { storedMessage }
		/// The large objects `message` references (-01 §6.1). Not part of the
		/// signed message; a Delivery Service may trim it per recipient.
		@inline(never) public var carrier: LargeObjectCarrier { storedCarrier }
		/// The Welcome for the members this commit adds; nil when it adds
		/// none.
		@inline(never) public var welcome: SentWelcome? { storedWelcome }
		public let pending: PendingCommit
		private let storedMessage: Message
		private let storedCarrier: LargeObjectCarrier
		private let storedWelcome: SentWelcome?

		init(
			message: Message, carrier: LargeObjectCarrier, welcome: SentWelcome?,
			pending: consuming PendingCommit
		) {
			self.storedMessage = message
			self.storedCarrier = carrier
			self.storedWelcome = welcome
			self.pending = pending
		}

		public consuming func takePending() -> PendingCommit {
			pending
		}
	}

	/// The outcome of receiving an authentic private commit.
	public enum CommitValidation: ~Copyable, Sendable {
		/// Authentic and valid: inspect `effects`, then `apply(onto:)`.
		case pending(PendingCommit)
		/// Authentic but invalid. Nothing to apply; the spent generation stays
		/// spent in the group.
		case rejected(CommitRejection)
		/// Decrypted and verified, but the commit references objects this member
		/// cannot resolve yet. Its message key is spent, as RFC 9420 §9.2
		/// requires once a message decrypts; retry with the held message and a
		/// carrier holding `missing`.
		case unresolved(UnresolvedMessage)
	}

	/// The outcome of receiving an authentic private proposal.
	public enum ProposalVerification: Sendable {
		case verified(VerifiedProposal)
		/// Opened but failed verification. Nothing to hold; the spent generation
		/// stays spent in the group.
		case rejected(CommitRejection)
		/// As ``CommitValidation/unresolved(_:)``, for a proposal.
		case unresolved(UnresolvedMessage)
	}

	/// A decrypted, signature-verified private handshake message held until
	/// the objects it references arrive. It holds plaintext group content:
	/// keep it as confidential as group state. Only this package creates one,
	/// and it cannot be persisted: its message key is already spent, so a
	/// restart before the retry loses the message.
	public struct UnresolvedMessage: Sendable {
		/// What to fetch before retrying.
		public let missing: Set<ReferenceID>
		public let missingProposals: Set<MLS.HashReference>
		public let preSharedKeyFailures: [MLS.PreSharedKeyFailure]
		public var sender: MLS.LeafIndex { frame.sender }
		public var epoch: UInt64 { frame.content.content.epoch }
		let frame: Group.Frame
		let base: MLS.GroupContext
		let lifetimeCheck: MLS.LifetimeCheck
	}

	/// A validated epoch advance, applied onto the live group with
	/// `apply(onto:)`. Applying onto a group that moved past `base` throws
	/// `staleBase`.
	public struct PendingCommit: ~Copyable, Sendable {
		@inline(never) public var effects: MLS.CommitEffects { storedEffects }
		private let storedEffects: MLS.CommitEffects
		let delta: MLS.GroupEngine.EpochDelta<EngineProjection>
		/// HPKE keys this commit made known: the path's node and leaf keys and
		/// the leaf keys of the Adds and Updates it applied. Added to the key
		/// store on apply.
		let learnedKeys: [HPKEPublicKeyRef: MLS.HpkePublicKey]
		/// Signatures of the leaves this commit adds or replaces (leaf
		/// signatures and key_package batch signatures), added to the
		/// signature store on apply.
		let learnedSignatures: [SignatureRef: Signature]
		/// Welcome inputs for the commit's added members; nil on a receiver.
		package let welcomeInputs: WelcomeInputs?
		package let confirmationTag: MLS.ConfirmationTag
		let opened: OpenedCommit?

		struct OpenedCommit: Sendable {
			let content: AuthenticatedContent
			let lifetimeCheck: MLS.LifetimeCheck
		}

		/// What a Welcome for this commit's added members is built from.
		package struct WelcomeInputs: Sendable {
			package let joinerSecret: SecretBytes
			package let welcomeSecret: SecretBytes
			/// The PSK secret the commit's key schedule used; all-zero
			/// (`Nh` bytes) when the commit has no PSK proposals.
			package let pskSecret: SecretBytes
			/// The leaves the commit's Adds filled; the Welcome covers each.
			package let addedLeaves: Set<MLS.LeafIndex>
			/// Per added leaf, the path secret at its lowest common ancestor
			/// with the committer; empty for a commit without a path and
			/// absent for a filtered ancestor.
			package let pathSecrets: [MLS.LeafIndex: SecretBytes]
		}

		@inline(never) public var base: MLS.GroupContext { delta.base }
		@inline(never) public var newContext: MLS.GroupContext { delta.newContext }
		@inline(never) package var newTree: MLS.TreeKEM.RatchetTree<HPKEPublicKeyRef> {
			delta.newTree
		}

		/// `newTree` as `slim_ratchet_tree` nodes (-01 §13), decoding each
		/// stored leaf record.
		package func newTreeNodes() throws -> [Node?] {
			try (0..<newTree.serializedNodeCount).map { index in
				if MLS.TreeMath.isLeaf(index) {
					return try newTree.leaf(at: MLS.LeafIndex(value: index / 2))
						.map {
							.leaf(try LeafNode(mlsEncoded: $0.encoded))
						}
				}
				return newTree.parent(at: index).map { .parent($0) }
			}
		}

		init(
			_ validated: consuming MLS.GroupEngine.ValidatedCommit<EngineProjection>,
			learnedKeys: [HPKEPublicKeyRef: MLS.HpkePublicKey],
			learnedSignatures: [SignatureRef: Signature],
			welcomeInputs: WelcomeInputs?,
			confirmationTag: MLS.ConfirmationTag,
			opened: OpenedCommit? = nil
		) {
			self.storedEffects = validated.effects
			self.delta = validated.takeDelta()
			self.learnedKeys = learnedKeys
			self.learnedSignatures = learnedSignatures
			self.welcomeInputs = welcomeInputs
			self.confirmationTag = confirmationTag
			self.opened = opened
		}

		/// Composes the epoch advance onto `live`, adds `learnedKeys` and
		/// `learnedSignatures` to its stores and prunes both to the new tree. A commit that
		/// removes this member returns `live` unchanged with a
		/// `membershipRemoved` effect; the group is then finished.
		public consuming func apply(onto live: Group) throws
			-> Transition<MLS.CommitEffects>
		{
			let removed = delta.removesMember
			let (core, localClient) = try delta.apply(
				onto: live.core, localClient: live.localClient)
			if removed { return Transition(group: live, output: storedEffects) }
			var result = live
			result.core = core
			result.localClient = localClient
			result.keys.merge(learnedKeys) { first, _ in first }
			result.signatures.merge(learnedSignatures) { first, _ in first }
			try result.pruneStores()
			return Transition(group: result, output: storedEffects)
		}
	}

	/// A proposal whose framing (signature, and membership tag or AEAD) and
	/// references have been verified, ready to be committed by reference.
	/// Only member senders are supported. A commit may reference it only in
	/// the group and epoch it was framed in.
	public struct VerifiedProposal: Sendable {
		public let sender: MLS.LeafIndex
		/// The epoch the proposal was framed in; `sender` is a leaf of this
		/// epoch's roster.
		public let epoch: UInt64
		let groupID: Data
		public let proposal: Proposal
		/// RFC 9420's `ProposalRef` over the proposal's authenticated content.
		public let ref: MLS.HashReference
		let resolved: ResolvedProposal
		let content: AuthenticatedContent
	}

	/// A proposal this member sent; transmit `message` with `carrier`.
	public struct SentProposal: Sendable {
		public let message: Message
		public let carrier: LargeObjectCarrier
		/// The same proposal as the receivers will verify it, for committing
		/// it by reference from this member.
		public let verified: VerifiedProposal
	}

	/// A decrypted, signature-verified application message. `sender` is a leaf
	/// in `epoch`'s roster; `senderSignatureKey` is the key the framing
	/// signature verified against.
	public struct Unprotected: Sendable {
		public let sender: MLS.LeafIndex
		public let epoch: UInt64
		public let senderSignatureKey: MLS.SignaturePublicKey
		public let authenticatedData: Data
		public let applicationData: Data
	}
}

extension MLS.Slim.Transition: Copyable where Output: Copyable {}

extension MLS.Slim.Transition where Output: Copyable {
	/// What to act on once `group` is adopted.
	@inline(never) public var output: Output { storedOutput }
}
