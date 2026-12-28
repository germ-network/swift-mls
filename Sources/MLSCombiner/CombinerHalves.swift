import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSProfileRFC9420
import MLSTreeMath
import SecretBytes

extension MLS.Combiner {
	/// One half's creation material for [`CombinerGroup/establish`]: the founder's
	/// own already-signed leaf and its private keys, a pre-generated group id (a
	/// group's id must appear inside its own creation-time `APQInfo`, so it exists
	/// before `create`), the `epochSecret` (RFC 9420 §11's fresh KDF.Nh value) and the
	/// `CommitRandomness` for the founding add-commit, and the peer's `KeyPackage` to
	/// add. The caller supplies this material; the rest of the randomness `establish`
	/// consumes flows through the two providers — the classical `psk_nonce` and each
	/// founding commit's private-framing reuse guard via `randomBytes`, and the
	/// Welcome/UpdatePath encapsulations via `hpkeSeal`, both `CipherSuiteProvider`
	/// requirements — so providers that make those deterministic reproduce
	/// establishment byte-for-byte.
	public struct HalfCreation: Sendable {
		public var groupID: Data
		public var leafNode: MLS.RFC9420.LeafNode
		public var leafSecretKey: MLS.HpkeSecretKey
		public var signingKey: MLS.SignatureSecretKey
		public var epochSecret: SecretBytes
		public var randomness: MLS.RFC9420.Group.CommitRandomness
		public var peerKeyPackage: MLS.RFC9420.KeyPackage

		public init(
			groupID: Data,
			leafNode: MLS.RFC9420.LeafNode,
			leafSecretKey: MLS.HpkeSecretKey,
			signingKey: MLS.SignatureSecretKey,
			epochSecret: SecretBytes,
			randomness: MLS.RFC9420.Group.CommitRandomness,
			peerKeyPackage: MLS.RFC9420.KeyPackage
		) {
			self.groupID = groupID
			self.leafNode = leafNode
			self.leafSecretKey = leafSecretKey
			self.signingKey = signingKey
			self.epochSecret = epochSecret
			self.randomness = randomness
			self.peerKeyPackage = peerKeyPackage
		}
	}

	/// What one half of a validated combiner join presents for the application to
	/// adjudicate before adopting the pair — the facts of that half's
	/// `MLS.RFC9420.Group.PendingJoin`, which `CombinerGroup.joining` consumes.
	public struct HalfJoin: Sendable {
		/// The half's members as the Welcome presents them.
		public let roster: [MLS.RFC9420.RosterEntry]
		/// The leaf that signed the half's Welcome (the committer).
		public let signer: MLS.LeafIndex
		/// The one-time KeyPackage this half's join used. Reported whether or not
		/// the application adopts the pair, so a declined join still deletes it.
		public let consumedKeyPackage: MLS.HashReference
		/// The joined half's context — `groupID`, `epoch`, `cipherSuite` — for the
		/// RFC 9420 §12.4.3.1 checks this library leaves to its caller, such as
		/// `group_id` uniqueness among the client's other groups.
		public let context: MLS.RFC9420.GroupContext
		/// The joiner's own leaf in this half.
		public let myLeafIndex: MLS.LeafIndex
	}

	/// A combiner join that passed each half's RFC 9420 join validation and this
	/// module's pair checks but is not yet adopted: the application reads `classical` and `pq`
	/// — the rosters and signers it is about to trust — and adopts with `apply()`
	/// or drops the value to decline. Single-use, like the `PendingJoin`s it
	/// consumes.
	public struct PendingJoinPair: ~Copyable, Sendable {
		// `@inline(never)` keeps a half read before `apply()` valid after it
		// (swiftlang/swift#94755; removal: germ-network/swift-mls#175).
		@inline(never) public var classical: HalfJoin { storedClassical }
		@inline(never) public var pq: HalfJoin { storedPQ }
		let group: CombinerGroup
		private let storedClassical: HalfJoin
		private let storedPQ: HalfJoin

		init(classical: HalfJoin, pq: HalfJoin, group: CombinerGroup) {
			self.storedClassical = classical
			self.storedPQ = pq
			self.group = group
		}

		/// Adopt the pair. Non-throwing: all validation happened in `joining`.
		public consuming func apply() -> CombinerGroup {
			group
		}
	}
}
