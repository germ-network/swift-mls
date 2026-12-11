import Foundation
import MLSCodec
import MLSCrypto
import MLSKeySchedule
import MLSSecretTree
import MLSTreeMath
import MLSVocabulary
import SecretBytes

extension MLS.GroupEngine {
	/// Everything unprotecting a *retained* epoch's `PrivateMessage` needs
	/// — frozen, because the live group has moved on: the group context
	/// this epoch's signatures bind, each member's signature key as of
	/// this epoch, and the consuming message-secret state. Deliberately
	/// NOT the epoch's `init_secret` or key-schedule tail (§9.2 requires
	/// those gone once the next epoch exists), and not its `membership_key`
	/// either — so a retained epoch's `PublicMessage` cannot be verified.
	///
	/// "Frozen" rather than "snapshot": a snapshot is a whole group's
	/// persisted state, which this is one section of.
	package struct MessageSecrets: Sendable {
		package let groupContext: MLS.GroupContext
		package let senderDataSecret: SecretBytes
		package let signatureKeys: [MLS.LeafIndex: MLS.SignaturePublicKey]
		package var tree: MLS.SecretTree.ConsumingSecretTree
		/// **Remote** senders' ratchet chains only. A local
		/// membership's own send ratchet lives on its `Membership.ownSend`, seeded
		/// from `tree` but never cached back here — so this map never keys a local
		/// leaf, and two local memberships never share a send position.
		package var chains: [ChainKey: MLS.KeySchedule.RatchetChain]

		package struct ChainKey: Hashable, Sendable {
			package let leaf: MLS.LeafIndex
			package let isHandshake: Bool

			package init(leaf: MLS.LeafIndex, isHandshake: Bool) {
				self.leaf = leaf
				self.isHandshake = isHandshake
			}
		}

		package init(
			groupContext: MLS.GroupContext, senderDataSecret: SecretBytes,
			signatureKeys: [MLS.LeafIndex: MLS.SignaturePublicKey],
			tree: MLS.SecretTree.ConsumingSecretTree,
			chains: [ChainKey: MLS.KeySchedule.RatchetChain] = [:]
		) {
			self.groupContext = groupContext
			self.senderDataSecret = senderDataSecret
			self.signatureKeys = signatureKeys
			self.tree = tree
			self.chains = chains
		}
	}
}
