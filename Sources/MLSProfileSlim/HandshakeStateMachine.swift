import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSGroupEngine
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes

extension MLS.Slim {
	public typealias CommitRandomness = MLS.CommitRandomness
	public typealias CommitRejection = MLS.CommitRejection

	/// A state advance: the `group` to adopt and persist, and the `output` to
	/// act on. Read `group` first; `takeOutput()` consumes the transition, so a
	/// `~Copyable` output such as a ``PendingCommit`` moves out exactly once.
	public struct Transition<Output: ~Copyable & Sendable>: ~Copyable, Sendable {
		public let group: Group
		public let output: Output

		init(group: Group, output: consuming Output) {
			self.group = group
			self.output = output
		}

		public consuming func takeOutput() -> Output {
			output
		}
	}

	/// A commit this member sent. `group` (in the enclosing ``Transition``) is
	/// the old epoch with any handshake generation the seal spent; adopt and
	/// persist it before transmitting `message` and `carrier`. Apply `pending`
	/// once the Delivery Service affirms the commit.
	public struct SentCommit: ~Copyable, Sendable {
		public let message: Message
		/// The large objects `message` references (-01 §6.1). Not part of the
		/// signed message; a Delivery Service may trim it per recipient.
		public let carrier: LargeObjectCarrier
		/// The Welcome for the members this commit adds; nil when it adds
		/// none.
		public let welcome: SentWelcome?
		public let pending: PendingCommit

		public consuming func takePending() -> PendingCommit {
			pending
		}
	}

	/// The outcome of receiving an authentic commit.
	public enum CommitValidation: ~Copyable, Sendable {
		/// Authentic and valid: inspect `effects`, then `apply(onto:)`.
		case pending(PendingCommit)
		/// Authentic but invalid. Nothing to apply; for a private commit the
		/// spent generation stays spent in the group.
		case rejected(CommitRejection)
		/// A private commit that decrypted and verified but references objects
		/// this member cannot resolve yet. Its message key is spent, as RFC 9420
		/// §9.2 requires once a message decrypts; retry with the held message
		/// and a carrier holding `missing`.
		case unresolved(UnresolvedMessage)
	}

	/// The outcome of receiving an authentic proposal.
	public enum ProposalVerification: Sendable {
		case verified(VerifiedProposal)
		/// A private proposal that opened but failed verification. Nothing to
		/// hold; the spent generation stays spent in the group.
		case rejected(CommitRejection)
		/// As ``CommitValidation/unresolved(_:)``, for a private proposal.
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
		public let effects: MLS.CommitEffects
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

		public var base: MLS.GroupContext { delta.base }
		public var newContext: MLS.GroupContext { delta.newContext }
		package var newTree: MLS.TreeKEM.RatchetTree<HPKEPublicKeyRef> { delta.newTree }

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
			self.effects = validated.effects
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
			let removed = !delta.removedMemberships.isEmpty
			let (core, memberships) = try delta.apply(
				onto: live.core, memberships: [live.membership])
			if removed { return Transition(group: live, output: effects) }
			var result = live
			result.core = core
			result.membership = memberships[0]
			result.keys.merge(learnedKeys) { first, _ in first }
			result.signatures.merge(learnedSignatures) { first, _ in first }
			try result.pruneStores()
			return Transition(group: result, output: effects)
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
