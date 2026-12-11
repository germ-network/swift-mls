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
		package let newMemberViews: [MLS.LeafIndex: LeafView<P.Slot>]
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
			newMemberViews: [MLS.LeafIndex: LeafView<P.Slot>],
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
			self.newMemberViews = newMemberViews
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
			guard core.context == base else {
				throw MLS.GroupError.staleBase
			}
			// The count check excludes a live membership list with a duplicated
			// leaf index matching a base that names it once, which would strand
			// the duplicate with stale keys.
			let liveLeaves = memberships.map(\.leafIndex)
			guard liveLeaves.count == baseMemberships.count,
				Set(liveLeaves) == baseMemberships
			else {
				throw MLS.GroupError.membershipMismatch
			}
			// Full eviction: every local membership was removed, so no member
			// could derive the new epoch — return inputs unchanged.
			if !removedMemberships.isEmpty, removedMemberships == baseMemberships {
				return (core: core, memberships: memberships)
			}
			var resultCore = core
			resultCore.context = newContext
			resultCore.replaceTree(newTree, memberViews: newMemberViews)
			resultCore.epoch = newEpoch
			resultCore.interimTranscriptHash = newInterimTranscriptHash
			var resultMemberships = memberships.filter {
				!removedMemberships.contains($0.leafIndex)
			}
			for index in resultMemberships.indices {
				guard
					let keys = newSecretKeysByLeaf[
						resultMemberships[index].leafIndex]
				else {
					throw MLS.GroupError.membershipMismatch
				}
				resultMemberships[index].secretKeys = keys
			}
			// Proposed-but-uncommitted self-Update secrets do not outlive the
			// epoch (forward secrecy).
			for index in resultMemberships.indices {
				resultMemberships[index].pendingUpdate = nil
			}
			// Drop the retired epoch's send ratchet heads; the new epoch starts
			// unseeded (forward secrecy, RFC 9420 §9.2).
			for index in resultMemberships.indices {
				resultMemberships[index].ownSend = MLS.Membership.OwnSendState(
					epoch: newContext.epoch)
			}
			// Retained old-epoch stores come from `core`; add the new epoch's
			// and prune against the new epoch.
			resultCore.messageSecrets[newContext.epoch] = newMessageStore
			resultCore.pruneMessageSecrets(currentEpoch: newContext.epoch)
			// Single-epoch (past epochs' export seeds are not retained).
			resultCore.exporterTrees = [newContext.epoch: newExporterTree]
			resultCore.resumptionPsks[newContext.epoch] = newResumptionPsk
			resultCore.pruneResumptionPsks(currentEpoch: newContext.epoch)
			return (core: resultCore, memberships: resultMemberships)
		}
	}
}
