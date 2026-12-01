import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSTreeKEM
import MLSVocabulary
import SecretBytes

extension MLS.GroupEngine {
	/// A commit the engine built: its effects and epoch delta, plus what the
	/// profile needs to seal it and write the Welcome. Read the copyable
	/// fields first, then `takeValidated()`.
	package struct ConstructedCommit<P: GroupProjection>: ~Copyable {
		package let confirmationTag: MLS.ConfirmationTag
		/// The leaves an Add filled, which the Welcome must cover.
		package let addedLeaves: Set<MLS.LeafIndex>
		package let joinerSecret: SecretBytes
		package let welcomeSecret: SecretBytes
		/// RFC 9420 §12.4.3.1: per added leaf, the path secret at its lowest
		/// common ancestor with the committer. Absent when the commit has no
		/// path or that ancestor is filtered.
		package let pathSecrets: [MLS.LeafIndex: SecretBytes]
		package let validated: ValidatedCommit<P>

		package init(
			confirmationTag: MLS.ConfirmationTag, addedLeaves: Set<MLS.LeafIndex>,
			joinerSecret: SecretBytes, welcomeSecret: SecretBytes,
			pathSecrets: [MLS.LeafIndex: SecretBytes],
			validated: consuming ValidatedCommit<P>
		) {
			self.confirmationTag = confirmationTag
			self.addedLeaves = addedLeaves
			self.joinerSecret = joinerSecret
			self.welcomeSecret = welcomeSecret
			self.pathSecrets = pathSecrets
			self.validated = validated
		}

		/// Consume the constructed commit and hand back its effects and delta,
		/// as `ValidatedCommit.takeDelta()` does across a module boundary.
		package consuming func takeValidated() -> ValidatedCommit<P> {
			validated
		}
	}
}

extension MLS.GroupEngine.Core {
	/// RFC 9420 §12.4 for the committer, from proposal validation to the new
	/// epoch. Never mutates `self` or `memberships`.
	///
	/// The profile keeps everything bound to its wire form and signer:
	/// - `signLeaf` builds and signs the committer's path leaf. It is called
	///   after the leaf's parent hash is fixed and the path keys pass the
	///   reuse, freshness and validity checks, and only then. Its arguments
	///   are the leaf's parent hash, the post-proposal tree with the new path
	///   installed, and the provisional extensions.
	/// - `frame` frames and signs the commit for the path it is given (nil
	///   when pathless) and returns the confirmed-transcript-hash input bytes.
	///   The path's node keys are slots, as the tree holds them.
	/// - `keyFor` resolves a copath recipient's slot to its HPKE key.
	///
	/// `pathRandomness` is the caller's randomness for the UpdatePath; nil
	/// builds a pathless commit. `requiresPath` forces one for a reason only
	/// the profile knows. `committer` must be one of `memberships`
	/// (`membershipMismatch` otherwise).
	package func constructedCommit(
		committer: MLS.LeafIndex,
		proposals: [(proposal: P.Proposal, sender: MLS.Sender)],
		pathRandomness: (
			firstPathSecret: SecretBytes, leafKey: MLS.HpkePublicKey,
			leafSecretKey: MLS.HpkeSecretKey
		)?,
		requiresPath: Bool,
		memberships: [MLS.Membership],
		migratedUpdateSecrets: [MLS.HpkePublicKey: MLS.HpkeSecretKey],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes?,
		currentTime: UInt64?,
		provider: any MLS.CipherSuiteProvider,
		keyFor: (_ node: UInt32, _ slot: P.Slot) -> MLS.HpkePublicKey?,
		signLeaf: (
			_ parentHash: Data, _ tree: MLS.TreeKEM.RatchetTree<P.Slot>,
			_ provisionalExtensions: [MLS.Extension]
		) throws -> P.Leaf,
		frame: (
			_ path: (leaf: P.Leaf, nodes: [MLS.TreeKEM.PathNode<P.Slot>])?
		) throws -> Data
	) throws -> MLS.GroupEngine.ConstructedCommit<P> {
		fatalError("not yet implemented")
	}
}
