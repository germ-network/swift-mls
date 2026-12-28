import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSSecretTree
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes

extension MLS.GroupEngine {
	/// The client-agnostic half of a group: the state identical for every
	/// local membership, one copy per group on a device. Retained history is
	/// bounded by `retention` at all times: changing the policy prunes at once.
	package struct Core<P: GroupProjection>: Sendable {
		package var context: MLS.GroupContext
		package private(set) var tree: MLS.TreeKEM.RatchetTree<P.Slot>
		/// Roster of non-blank leaves, keyed by `tree.nonBlankLeaves()` indices.
		package private(set) var memberViews: [MLS.LeafIndex: LeafView<P.Slot>]
		package var interimTranscriptHash: Data
		package var epoch: MLS.EpochSecrets

		package var retention: MLS.RetentionPolicy {
			didSet { pruneResumptionPsks(currentEpoch: context.epoch) }
		}

		/// Keyed by epoch; holds no epoch below `retention.resumptionPskDepth`
		/// behind the current one.
		package var resumptionPsks: [UInt64: SecretBytes]

		/// Keyed by epoch; holds no epoch below `retention.messageSecretsDepth`
		/// behind the current one.
		package var messageSecrets: [UInt64: MessageSecrets]

		/// The current epoch's consuming exporter tree only.
		package var exporterTrees: [UInt64: MLS.Extensions.ExporterTree]

		package init(
			context: MLS.GroupContext, tree: MLS.TreeKEM.RatchetTree<P.Slot>,
			memberViews: [MLS.LeafIndex: LeafView<P.Slot>],
			interimTranscriptHash: Data, epoch: MLS.EpochSecrets,
			retention: MLS.RetentionPolicy = MLS.RetentionPolicy(),
			resumptionPsks: [UInt64: SecretBytes],
			messageSecrets: [UInt64: MessageSecrets] = [:],
			exporterTrees: [UInt64: MLS.Extensions.ExporterTree] = [:]
		) {
			self.context = context
			self.tree = tree
			self.memberViews = memberViews
			self.interimTranscriptHash = interimTranscriptHash
			self.epoch = epoch
			self.retention = retention
			self.resumptionPsks = resumptionPsks
			self.messageSecrets = messageSecrets
			self.exporterTrees = exporterTrees
		}

		package var roster: [MLS.RosterEntry] {
			memberViews.sorted { $0.key.value < $1.key.value }
				.map {
					MLS.RosterEntry(
						leaf: $0.key, presentation: $0.value.presentation)
				}
		}

		package mutating func replaceTree(
			_ tree: MLS.TreeKEM.RatchetTree<P.Slot>,
			memberViews: [MLS.LeafIndex: LeafView<P.Slot>]
		) {
			self.tree = tree
			self.memberViews = memberViews
		}

		/// Drops resumption PSKs older than `retention.resumptionPskDepth`
		/// epochs behind `currentEpoch`, saturating at epoch 0.
		package mutating func pruneResumptionPsks(currentEpoch: UInt64) {
			// Saturating: at epochs below the depth, everything survives.
			let depth = UInt64(retention.resumptionPskDepth)
			let floor = currentEpoch >= depth ? currentEpoch - depth : 0
			resumptionPsks = resumptionPsks.filter { $0.key >= floor }
		}

		/// Drops message secrets older than `retention.messageSecretsDepth`
		/// epochs behind `currentEpoch`, saturating at epoch 0.
		package mutating func pruneMessageSecrets(currentEpoch: UInt64) {
			// Saturating: at epochs below the depth, everything survives.
			let depth = UInt64(retention.messageSecretsDepth)
			let floor = currentEpoch >= depth ? currentEpoch - depth : 0
			messageSecrets = messageSecrets.filter { $0.key >= floor }
		}

		/// Builds, without installing, an epoch's message-secret store and
		/// exporter tree from that epoch's inputs alone: it never reads a live
		/// group's more-consumed message state.
		package static func makeEpochMessageState(
			context: MLS.GroupContext,
			senderDataSecret: some ContiguousBytes,
			encryptionSecret: some ContiguousBytes,
			applicationExportSecret: some ContiguousBytes,
			memberViews: [MLS.LeafIndex: LeafView<P.Slot>],
			leafCount: MLS.LeafCount
		) throws -> (store: MessageSecrets, exporter: MLS.Extensions.ExporterTree) {
			var signatureKeys: [MLS.LeafIndex: MLS.SignaturePublicKey] = [:]
			for (leafIndex, view) in memberViews {
				signatureKeys[leafIndex] = view.signatureKey
			}
			let store = try MessageSecrets(
				groupContext: context,
				// Held zeroizing for the epoch's life: `senderDataSecret` seeds
				// every message's sender-data key, so it is retained the whole
				// epoch, not consumed in-flight.
				senderDataSecret: SecretBytes(bytes: senderDataSecret),
				signatureKeys: signatureKeys,
				tree: MLS.SecretTree.ConsumingSecretTree(
					encryptionSecret: encryptionSecret,
					leafCount: leafCount))
			// draft-ietf-mls-extensions-08 §4.4: build this epoch's consuming
			// Exporter Tree from `application_export_secret` rather than
			// retaining the raw root (RFC 9420 §9.2 forward secrecy).
			let exporter = try MLS.Extensions.ExporterTree(
				applicationExportSecret: applicationExportSecret)
			return (store, exporter)
		}

		/// Installs an epoch's message state, prunes message secrets to the
		/// retention window, and keeps only that epoch's exporter tree.
		package mutating func installMessageSecrets(
			context: MLS.GroupContext,
			senderDataSecret: some ContiguousBytes,
			encryptionSecret: some ContiguousBytes,
			applicationExportSecret: some ContiguousBytes
		) throws {
			let (store, exporter) = try Self.makeEpochMessageState(
				context: context, senderDataSecret: senderDataSecret,
				encryptionSecret: encryptionSecret,
				applicationExportSecret: applicationExportSecret,
				memberViews: memberViews, leafCount: tree.leafCount)
			messageSecrets[context.epoch] = store
			pruneMessageSecrets(currentEpoch: context.epoch)
			// Single-epoch (past epochs' seeds aren't retained), so this drops any
			// prior epoch's tree.
			exporterTrees = [context.epoch: exporter]
		}
	}
}
