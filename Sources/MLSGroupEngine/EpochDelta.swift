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
		/// The local membership's leaf this delta was validated against.
		package let baseLeaf: MLS.LeafIndex
		package let newContext: MLS.GroupContext
		package let newTree: MLS.TreeKEM.RatchetTree<P.Slot>
		package let newMemberViews: [MLS.LeafIndex: LeafView<P.Slot>]
		package let newEpoch: MLS.EpochSecrets
		package let newSecretKeys: [UInt32: MLS.HpkeSecretKey]
		package let newInterimTranscriptHash: Data
		package let newMessageStore: MessageSecrets
		package let newExporterTree: MLS.Extensions.ExporterTree
		package let newResumptionPsk: SecretBytes
		/// Whether this commit removes the local membership.
		package let removesMember: Bool

		package init(
			base: MLS.GroupContext, baseLeaf: MLS.LeafIndex,
			newContext: MLS.GroupContext, newTree: MLS.TreeKEM.RatchetTree<P.Slot>,
			newMemberViews: [MLS.LeafIndex: LeafView<P.Slot>],
			newEpoch: MLS.EpochSecrets,
			newSecretKeys: [UInt32: MLS.HpkeSecretKey],
			newInterimTranscriptHash: Data, newMessageStore: MessageSecrets,
			newExporterTree: MLS.Extensions.ExporterTree, newResumptionPsk: SecretBytes,
			removesMember: Bool
		) {
			self.base = base
			self.baseLeaf = baseLeaf
			self.newContext = newContext
			self.newTree = newTree
			self.newMemberViews = newMemberViews
			self.newEpoch = newEpoch
			self.newSecretKeys = newSecretKeys
			self.newInterimTranscriptHash = newInterimTranscriptHash
			self.newMessageStore = newMessageStore
			self.newExporterTree = newExporterTree
			self.newResumptionPsk = newResumptionPsk
			self.removesMember = removesMember
		}

		/// Composes the advance onto `core` and `localClient`. Throws `staleBase`
		/// unless `core.context == base`, and `localClientMismatch` unless the
		/// membership's leaf is `baseLeaf`. Returns its inputs unchanged when the
		/// commit removes the membership.
		package consuming func apply(
			onto core: Core<P>, localClient: MLS.LocalClient
		) throws -> (core: Core<P>, localClient: MLS.LocalClient) {
			guard core.context == base else {
				throw MLS.GroupError.staleBase
			}
			guard localClient.leafIndex == baseLeaf else {
				throw MLS.GroupError.localClientMismatch
			}
			// The member was removed, so it could not derive the new epoch.
			if removesMember {
				return (core: core, localClient: localClient)
			}
			var resultCore = core
			resultCore.context = newContext
			resultCore.replaceTree(newTree, memberViews: newMemberViews)
			resultCore.epoch = newEpoch
			resultCore.interimTranscriptHash = newInterimTranscriptHash
			var resultLocalClient = localClient
			resultLocalClient.secretKeys = newSecretKeys
			// Proposed-but-uncommitted self-Update secrets do not outlive the
			// epoch (forward secrecy).
			resultLocalClient.pendingUpdate = nil
			// Drop the retired epoch's send ratchet heads; the new epoch starts
			// unseeded (forward secrecy, RFC 9420 §9.2).
			resultLocalClient.ownSend = MLS.LocalClient.OwnSendState(
				epoch: newContext.epoch)
			// Retained old-epoch stores come from `core`; add the new epoch's
			// and prune against the new epoch.
			resultCore.messageSecrets[newContext.epoch] = newMessageStore
			resultCore.pruneMessageSecrets(currentEpoch: newContext.epoch)
			// Single-epoch (past epochs' export seeds are not retained).
			resultCore.exporterTrees = [newContext.epoch: newExporterTree]
			resultCore.resumptionPsks[newContext.epoch] = newResumptionPsk
			resultCore.pruneResumptionPsks(currentEpoch: newContext.epoch)
			return (core: resultCore, localClient: resultLocalClient)
		}
	}
}
