import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSGroupEngine
import MLSKeySchedule
import MLSTreeKEM
import SecretBytes

extension MLS.RFC9420 {
	/// The client-agnostic half of a group (D18): everything that is identical
	/// for every member — the `GroupContext`, public tree, transcript hash,
	/// epoch secrets, resumption PSKs, the receive-side message-secret state
	/// (the consuming secret tree and remote senders' ratchet chains), and the
	/// exporter tree. **One copy per group on a device**, shared by every local
	/// `Membership`; the composite an app holds is `Group { core, memberships }`.
	///
	/// Slice 1a keeps the per-epoch `MessageSecrets` whole here; the send-side
	/// slice moves each local leaf's own chains and send positions onto its
	/// `Membership`, leaving only remote chains + the secret tree here.
	public struct GroupCore: Sendable {
		var state: MLS.GroupEngine.Core<EngineProjection>

		public internal(set) var context: GroupContext {
			get { state.context }
			set { state.context = newValue }
		}

		package var tree: MLS.RFC9420.RatchetTree {
			state.tree
		}

		package mutating func replaceTree(_ newTree: MLS.RFC9420.RatchetTree) throws {
			state.replaceTree(
				newTree, memberViews: try EngineProjection.memberViews(of: newTree))
		}

		public internal(set) var interimTranscriptHash: Data {
			get { state.interimTranscriptHash }
			set { state.interimTranscriptHash = newValue }
		}

		public internal(set) var epoch: Group.EpochSecrets {
			get { state.epoch }
			set { state.epoch = newValue }
		}

		/// See `Group.RetentionPolicy`. Lowering it prunes immediately, not at the next
		/// commit — a group that never processes another commit must still be
		/// able to shed history.
		public var retention: Group.RetentionPolicy {
			get { state.retention }
			set { state.retention = newValue }
		}

		/// `resumption_psk` for recent epochs, keyed by epoch — bounded by
		/// `retention.resumptionPskDepth`. Held zeroizing; the single retained
		/// representation of each epoch's resumption PSK.
		var resumptionPsks: [UInt64: SecretBytes] {
			get { state.resumptionPsks }
			set { state.resumptionPsks = newValue }
		}

		/// Per-epoch application-message state (secret tree, ratchets, epoch
		/// snapshots) — the §9.2 consuming store, bounded by
		/// `retention.messageSecretsDepth`. See `MessageProtection.swift`.
		var messageSecrets: [UInt64: Group.MessageSecrets] {
			get { state.messageSecrets }
			set { state.messageSecrets = newValue }
		}

		/// The current epoch's draft §4.4 Exporter Tree — the *consuming* tree,
		/// never the raw root (forward secrecy, RFC 9420 §9.2). Keyed by epoch and
		/// reset to the current epoch on every install.
		var exporterTrees: [UInt64: MLS.Extensions.ExporterTree] {
			get { state.exporterTrees }
			set { state.exporterTrees = newValue }
		}

		mutating func pruneResumptionPsks(currentEpoch: UInt64) {
			state.pruneResumptionPsks(currentEpoch: currentEpoch)
		}

		init(state: MLS.GroupEngine.Core<EngineProjection>) {
			self.state = state
		}

		init(
			context: GroupContext, tree: MLS.RFC9420.RatchetTree,
			interimTranscriptHash: Data, epoch: Group.EpochSecrets,
			retention: Group.RetentionPolicy = Group.RetentionPolicy(),
			resumptionPsks: [UInt64: SecretBytes],
			messageSecrets: [UInt64: Group.MessageSecrets] = [:],
			exporterTrees: [UInt64: MLS.Extensions.ExporterTree] = [:]
		) throws {
			self.state = MLS.GroupEngine.Core(
				context: context, tree: tree,
				memberViews: try EngineProjection.memberViews(of: tree),
				interimTranscriptHash: interimTranscriptHash, epoch: epoch,
				retention: retention, resumptionPsks: resumptionPsks,
				messageSecrets: messageSecrets, exporterTrees: exporterTrees)
		}
	}
}
