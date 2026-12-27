import MLSCodec
import MLSCrypto
import MLSProfileRFC9420
import SecretBytes

extension MLS.Combiner {
	/// One combiner group's exported per-half state, for persistence. Each half is a
	/// `SecretArchive` (zeroizing; the caller seals it at its own boundary before
	/// storing). The PSK store is deliberately NOT here: it is ephemeral plumbing —
	/// a live `apq_psk` is already folded into the epoch secrets by the commit that
	/// referenced it, so it holds nothing the archived group state does not.
	public struct CombinerGroupState: Sendable {
		public var classical: SecretArchive
		public var pq: SecretArchive

		public init(classical: SecretArchive, pq: SecretArchive) {
			self.classical = classical
			self.pq = pq
		}
	}
}

extension MLS.Combiner.CombinerGroup {
	/// Export both halves' state for persistence (each a zeroizing `SecretArchive`
	/// the caller seals). The PSK store is not exported (ephemeral).
	public func exportState() throws -> MLS.Combiner.CombinerGroupState {
		MLS.Combiner.CombinerGroupState(
			classical: try classical.archive(), pq: try pq.archive())
	}

	/// Rebuild a combiner group from exported state, with a fresh (empty) PSK store —
	/// a live `apq_psk` is already folded into the archived epoch secrets.
	public static func restore(
		from state: MLS.Combiner.CombinerGroupState,
		classicalProvider: any MLS.CipherSuiteProvider,
		pqProvider: any MLS.CipherSuiteProvider,
		codepoints: MLS.Combiner.Codepoints = .deployed
	) throws -> MLS.Combiner.CombinerGroup {
		MLS.Combiner.CombinerGroup(
			classical: try MLS.RFC9420.Group.restore(
				from: state.classical, classicalProvider),
			pq: try MLS.RFC9420.Group.restore(from: state.pq, pqProvider),
			pskStore: MLS.Combiner.PSKStore(),
			codepoints: codepoints)
	}
}
