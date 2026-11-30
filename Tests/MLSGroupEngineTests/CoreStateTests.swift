import Foundation
import MLSCodec
import MLSCrypto
import MLSGroupEngine
import MLSTreeKEM
import MLSVocabulary
import SecretBytes
import Testing

/// Group-core state over a profile that is not RFC 9420.
@Suite struct CoreStateTests {
	private typealias Projection = SyntheticProjection

	private func makeContext(epoch: UInt64) -> MLS.GroupContext {
		MLS.GroupContext(
			version: .mls10, cipherSuite: .curve25519Aes128, groupID: syntheticGroupID,
			epoch: epoch, treeHash: Data([0xAA]), confirmedTranscriptHash: Data([0xBB]),
			extensions: [])
	}

	private func makeEpochSecrets() throws -> MLS.EpochSecrets {
		MLS.EpochSecrets(
			restoringInitSecret: try SecretBytes(
				bytes: Data(repeating: 0x01, count: 32)),
			exporterSecret: try SecretBytes(bytes: Data(repeating: 0x02, count: 32)),
			epochAuthenticator: Data(repeating: 0x03, count: 32),
			membershipKey: try SecretBytes(bytes: Data(repeating: 0x04, count: 32)))
	}

	private func makeCore(
		epoch: UInt64,
		retention: MLS.RetentionPolicy = MLS.RetentionPolicy(),
		resumptionPsks: [UInt64: SecretBytes] = [:]
	) throws -> MLS.GroupEngine.Core<Projection> {
		MLS.GroupEngine.Core<Projection>(
			context: makeContext(epoch: epoch),
			tree: try syntheticTree([syntheticLeaf("a", at: 0)]),
			interimTranscriptHash: Data([0xCC]),
			epoch: try makeEpochSecrets(),
			retention: retention,
			resumptionPsks: resumptionPsks)
	}

	/// Changing the retention policy prunes resumption PSKs at once.
	@Test
	func retentionChangePrunesResumptionPsks() throws {
		var psks: [UInt64: SecretBytes] = [:]
		for epoch: UInt64 in 0...5 {
			psks[epoch] = try SecretBytes(
				bytes: Data(repeating: UInt8(epoch + 1), count: 32))
		}
		var core = try makeCore(
			epoch: 5, retention: MLS.RetentionPolicy(resumptionPskDepth: 5),
			resumptionPsks: psks)

		core.retention = MLS.RetentionPolicy(resumptionPskDepth: 2)
		#expect(Set(core.resumptionPsks.keys) == [3, 4, 5])
		for epoch: UInt64 in 3...5 {
			#expect(core.resumptionPsks[epoch] == psks[epoch])
		}

		// Depth 0 keeps only the current epoch.
		core.retention = MLS.RetentionPolicy(resumptionPskDepth: 0)
		#expect(Set(core.resumptionPsks.keys) == [5])
		#expect(core.resumptionPsks[5] == psks[5])

		// Pruning anchors on context.epoch even when no entry sits at context.epoch.
		var sparse = try makeCore(
			epoch: 5, retention: MLS.RetentionPolicy(resumptionPskDepth: 5),
			resumptionPsks: [1: psks[1]!, 2: psks[2]!, 3: psks[3]!])
		sparse.retention.resumptionPskDepth = 2
		#expect(Set(sparse.resumptionPsks.keys) == [3])
		#expect(sparse.resumptionPsks[3] == psks[3])
	}

	/// Below the retention depth, pruning keeps every epoch.
	@Test
	func pruneSaturatesBelowDepth() throws {
		var psks: [UInt64: SecretBytes] = [:]
		for epoch: UInt64 in 0...3 {
			psks[epoch] = try SecretBytes(
				bytes: Data(repeating: UInt8(epoch + 10), count: 32))
		}
		var core = try makeCore(
			epoch: 2, retention: MLS.RetentionPolicy(resumptionPskDepth: 5),
			resumptionPsks: [0: psks[0]!, 1: psks[1]!, 2: psks[2]!])

		core.pruneResumptionPsks(currentEpoch: 2)
		#expect(Set(core.resumptionPsks.keys) == [0, 1, 2])
		for epoch: UInt64 in 0...2 {
			#expect(core.resumptionPsks[epoch] == psks[epoch])
		}

		// Boundary: currentEpoch == depth saturates at 0 and keeps epoch 0.
		var atDepth = try makeCore(
			epoch: 3, retention: MLS.RetentionPolicy(resumptionPskDepth: 3),
			resumptionPsks: psks)
		atDepth.pruneResumptionPsks(currentEpoch: 3)
		#expect(Set(atDepth.resumptionPsks.keys) == [0, 1, 2, 3])

		// Epoch 0 with depth 0 still retains epoch 0.
		var atZero = try makeCore(
			epoch: 0, retention: MLS.RetentionPolicy(resumptionPskDepth: 0),
			resumptionPsks: [0: psks[0]!])
		atZero.pruneResumptionPsks(currentEpoch: 0)
		#expect(Set(atZero.resumptionPsks.keys) == [0])
	}

	/// The epoch store holds a signature key for exactly the non-blank leaves.
	@Test(.disabled("pending"))
	func epochMessageStateKeysEveryNonBlankLeafBySignatureKey() throws {
		Issue.record("pending")
	}

	/// Installing prunes message secrets to the retention depth.
	@Test(.disabled("pending"))
	func installMessageSecretsPrunesToRetentionDepth() throws {
		Issue.record("pending")
	}

	/// Installing keeps only the installed epoch's exporter tree.
	@Test(.disabled("pending"))
	func installMessageSecretsKeepsOnlyCurrentExporterTree() throws {
		Issue.record("pending")
	}

	/// Building the epoch store throws when a non-blank leaf does not decode.
	@Test(.disabled("pending"))
	func epochMessageStateThrowsWhenALeafDoesNotDecode() throws {
		Issue.record("pending")
	}
}
