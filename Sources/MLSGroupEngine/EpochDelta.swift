import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes

extension MLS.GroupEngine {
	/// One commit's epoch advance, derived from the commit and `base` alone:
	/// nothing here reads `base`'s message-secret state, so it composes onto a
	/// more-consumed live group, at most once.
	package struct EpochDelta<P: GroupProjection>: ~Copyable, Sendable {
		/// The whole context this delta was validated against.
		package let base: MLS.GroupContext
		/// The local memberships' leaves this delta was validated against.
		package let baseMemberships: Set<MLS.LeafIndex>
		package let newContext: MLS.GroupContext
		package let newTree: MLS.TreeKEM.RatchetTree<P.Slot>
		package let newEpoch: MLS.EpochSecrets
		/// One entry per surviving membership, keyed by its leaf.
		package let newSecretKeysByLeaf: [MLS.LeafIndex: [UInt32: MLS.HpkeSecretKey]]
		package let newInterimTranscriptHash: Data
		package let newMessageStore: MessageSecrets
		package let newExporterTree: MLS.Extensions.ExporterTree
		package let newResumptionPsk: SecretBytes
		/// The local memberships this commit removes; all of `baseMemberships`
		/// for a full eviction.
		package let removedMemberships: Set<MLS.LeafIndex>

		package init(
			base: MLS.GroupContext, baseMemberships: Set<MLS.LeafIndex>,
			newContext: MLS.GroupContext, newTree: MLS.TreeKEM.RatchetTree<P.Slot>,
			newEpoch: MLS.EpochSecrets,
			newSecretKeysByLeaf: [MLS.LeafIndex: [UInt32: MLS.HpkeSecretKey]],
			newInterimTranscriptHash: Data, newMessageStore: MessageSecrets,
			newExporterTree: MLS.Extensions.ExporterTree, newResumptionPsk: SecretBytes,
			removedMemberships: Set<MLS.LeafIndex>
		) {
			self.base = base
			self.baseMemberships = baseMemberships
			self.newContext = newContext
			self.newTree = newTree
			self.newEpoch = newEpoch
			self.newSecretKeysByLeaf = newSecretKeysByLeaf
			self.newInterimTranscriptHash = newInterimTranscriptHash
			self.newMessageStore = newMessageStore
			self.newExporterTree = newExporterTree
			self.newResumptionPsk = newResumptionPsk
			self.removedMemberships = removedMemberships
		}

		/// Composes the advance onto `core` and `memberships`. Throws `staleBase`
		/// unless `core.context == base`, and `membershipMismatch` unless the
		/// memberships' leaves are exactly `baseMemberships`. Returns its inputs
		/// unchanged when every base membership is removed.
		package consuming func apply(
			onto core: Core<P>, memberships: [MLS.Membership]
		) throws -> (core: Core<P>, memberships: [MLS.Membership]) {
			fatalError("unimplemented")
		}
	}
}
