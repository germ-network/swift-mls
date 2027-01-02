import Foundation
import MLSCodec
import SecretBytes
import Testing

@testable import MLSProfileRFC9420

/// Restore reports the first failure in a fixed section order (config,
/// context, suite, lengths, tree, resumption PSKs, message secrets, exporter
/// tree; then per local client: tree secret keys, pending update, own send), so
/// a snapshot with two faults always names the same one.
@Suite("Snapshot restore failure order")
struct SnapshotRestoreOrderTests {
	private typealias Group = MLS.RFC9420.Group
	private static let provider = SelfInteropTests.provider

	private static func snapshot() throws -> Group.Snapshot {
		try SelfInteropTests.createGroup(try SelfInteropTests.member("solo")).makeSnapshot()
	}

	private static func restoreError(_ snapshot: Group.Snapshot) -> (any Error)? {
		do {
			_ = try Group.restore(from: snapshot, provider)
			return nil
		} catch {
			return error
		}
	}

	@Test("a wrong-length init_secret is reported before a corrupt ratchet tree")
	func epochSecretLengthBeforeTree() throws {
		var snapshot = try Self.snapshot()
		let nh = Self.provider.hashSize
		snapshot.core.epochSecrets.initSecret = try SecretBytes(
			bytes: Data(repeating: 1, count: nh + 1))
		snapshot.core.ratchetTree = Data([0xFF])
		let error = Self.restoreError(snapshot) as? MLS.RFC9420.SnapshotError
		#expect(error == .wrongLength(field: "init_secret", expected: nh, actual: nh + 1))
	}

	@Test("a corrupt ratchet tree is reported before empty resumption PSKs")
	func treeBeforeResumptionPsks() throws {
		var snapshot = try Self.snapshot()
		snapshot.core.ratchetTree = Data([0xFF])
		snapshot.core.resumptionPsks = MLS.RFC9420.IntegerKeyedMap([:])
		let error = try #require(Self.restoreError(snapshot))
		#expect(error as? MLS.CodecError == .reservedVarintPrefix)
	}

	@Test(
		"a wrong-length interim_transcript_hash is reported before a wrong-length init_secret"
	)
	func interimHashBeforeEpochSecrets() throws {
		var snapshot = try Self.snapshot()
		let nh = Self.provider.hashSize
		snapshot.core.interimTranscriptHash = Data(repeating: 1, count: nh - 1)
		snapshot.core.epochSecrets.initSecret = try SecretBytes(
			bytes: Data(repeating: 1, count: nh + 1))
		let error = Self.restoreError(snapshot) as? MLS.RFC9420.SnapshotError
		#expect(
			error
				== .wrongLength(
					field: "interim_transcript_hash", expected: nh,
					actual: nh - 1))
	}

	@Test("empty tree_secret_keys are reported before an empty pending update")
	func treeSecretKeysBeforePendingUpdate() throws {
		var snapshot = try Self.snapshot()
		let leaf = try #require(snapshot.localClients.entries.keys.first)
		snapshot.localClients.entries[leaf]?.treeSecretKeys = MLS.RFC9420.IntegerKeyedMap(
			[:]
		)
		snapshot.localClients.entries[leaf]?.pendingUpdate = MLS.RFC9420.IntegerKeyedMap([:]
		)
		let error = Self.restoreError(snapshot) as? MLS.RFC9420.SnapshotError
		#expect(error == .unexpectedlyEmpty(field: "tree_secret_keys"))
	}

	@Test("an empty pending update is reported before a malformed own-send chain")
	func pendingUpdateBeforeOwnSend() throws {
		var snapshot = try Self.snapshot()
		let leaf = try #require(snapshot.localClients.entries.keys.first)
		let retiredWithSecret = Group.ChainArchive(
			headGeneration: 1 << 32,
			headSecret: SecretField(
				wrappedValue: try SecretBytes(
					bytes: Data(repeating: 1, count: Self.provider.hashSize))),
			skipped: MLS.RFC9420.IntegerKeyedMap([:]))
		snapshot.localClients.entries[leaf]?.pendingUpdate = MLS.RFC9420.IntegerKeyedMap([:]
		)
		snapshot.localClients.entries[leaf]?.ownSend = Group.OwnSendArchive(
			handshakeChain: retiredWithSecret, applicationChain: retiredWithSecret)
		let error = Self.restoreError(snapshot) as? MLS.RFC9420.SnapshotError
		#expect(error == .unexpectedlyEmpty(field: "pending_update"))
	}

	@Test("empty resumption PSKs are reported before empty message secrets")
	func resumptionPsksBeforeMessageSecrets() throws {
		var snapshot = try Self.snapshot()
		snapshot.core.resumptionPsks = MLS.RFC9420.IntegerKeyedMap([:])
		snapshot.core.messageSecrets = MLS.RFC9420.IntegerKeyedMap([:])
		let error = Self.restoreError(snapshot) as? MLS.RFC9420.SnapshotError
		#expect(error == .unexpectedlyEmpty(field: "resumption_psks"))
	}

	@Test("empty message secrets are reported before a malformed exporter tree")
	func messageSecretsBeforeExporterTree() throws {
		var snapshot = try Self.snapshot()
		snapshot.core.messageSecrets = MLS.RFC9420.IntegerKeyedMap([:])
		try #require(snapshot.core.exporterTree != nil)
		snapshot.core.exporterTree?.leafCount = 3
		let error = Self.restoreError(snapshot) as? MLS.RFC9420.SnapshotError
		#expect(error == .unexpectedlyEmpty(field: "message_secrets"))
	}

	private static func twoClientSnapshot() throws -> Group.Snapshot {
		let t = try TrioFixture.trio()
		var snapshot = try t.aliceView.makeSnapshot()
		snapshot.localClients.entries.merge(
			try t.bobView.makeSnapshot().localClients.entries
		) { first, _ in first }
		return snapshot
	}

	@Test("a corrupt ratchet tree is reported before a second local client")
	func treeBeforeLocalClientCount() throws {
		var snapshot = try Self.twoClientSnapshot()
		snapshot.core.ratchetTree = Data([0xFF])
		let error = try #require(Self.restoreError(snapshot))
		#expect(error as? MLS.CodecError == .reservedVarintPrefix)
	}

	@Test("a second local client is reported before empty tree_secret_keys")
	func localClientCountBeforeTreeSecretKeys() throws {
		var snapshot = try Self.twoClientSnapshot()
		for leaf in snapshot.localClients.entries.keys {
			snapshot.localClients.entries[leaf]?.treeSecretKeys =
				MLS.RFC9420.IntegerKeyedMap([:])
		}
		let error = Self.restoreError(snapshot) as? MLS.RFC9420.SnapshotError
		#expect(error == .multipleLocalClients(count: 2))
	}
}
