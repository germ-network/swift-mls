import Crypto
import Foundation
import MLSCodec
import MLSExtensions
import MLSKeySchedule
import MLSVectorSupport
import SecretBytes
import Testing

@testable import MLSProfileRFC9420

/// Byte-pins the format-2 encoding (spec/snapshot.md §4) of a `Snapshot` with
/// every section populated except the reserved `config`, so a renumbered or
/// de-integer-keyed coding key fails here even though value round-trips still
/// pass. The value is hand-built: the encoder does not validate content, and
/// fixed bytes keep the vector deterministic.
@Suite("Snapshot format-2 golden bytes")
struct SnapshotGoldenTests {
	private typealias Group = MLS.RFC9420.Group

	private static func secret(_ byte: UInt8, _ count: Int = 4) throws -> SecretBytes {
		try SecretBytes(bytes: Data(repeating: byte, count: count))
	}

	private static func field(_ byte: UInt8) throws -> SecretField<SecretBytes> {
		SecretField(wrappedValue: try secret(byte))
	}

	private static func chain(head: UInt64, _ byte: UInt8?, skippedAt generation: UInt64?)
		throws -> Group.ChainArchive
	{
		var skipped: [UInt64: Group.SkippedKeyArchive] = [:]
		if let generation {
			skipped[generation] = Group.SkippedKeyArchive(
				key: try secret(0x5A), nonce: Data([0x4E, 0x4F]))
		}
		return Group.ChainArchive(
			headGeneration: head,
			headSecret: try byte.map { try field($0) },
			skipped: MLS.RFC9420.IntegerKeyedMap(skipped))
	}

	private static func secretTree(leafCount: UInt32, _ byte: UInt8) throws
		-> Group.SecretTreeStateArchive
	{
		Group.SecretTreeStateArchive(
			leafCount: leafCount,
			nodeSecrets: MLS.RFC9420.IntegerKeyedMap([
				1: try field(byte), 2: try field(byte + 1),
			]))
	}

	private static func fullyPopulated() throws -> Group.Snapshot {
		let store = Group.MessageSecretStoreArchive(
			groupContext: Data([0xC0, 0x01]),
			senderDataSecret: try secret(0x5D),
			signatureKeys: MLS.RFC9420.IntegerKeyedMap([
				0: Data([0x51]), 1: Data([0x52]),
			]),
			secretTree: try secretTree(leafCount: 2, 0x70),
			chains: MLS.RFC9420.IntegerKeyedMap([
				2: try chain(head: 3, 0x61, skippedAt: 1),
				3: try chain(head: 1 << 32, nil, skippedAt: 7),
			]))
		let core = Group.CoreArchive(
			groupContext: Data([0xC0, 0x01]),
			ratchetTree: Data([0x7E, 0xE0]),
			interimTranscriptHash: Data([0x17, 0x17]),
			epochSecrets: Group.EpochSecretsArchive(
				initSecret: try secret(0x01), exporterSecret: try secret(0x02),
				epochAuthenticator: Data([0x03]), membershipKey: try secret(0x04)),
			resumptionPsks: MLS.RFC9420.IntegerKeyedMap([
				4: try field(0x44), 5: try field(0x45),
			]),
			messageSecrets: MLS.RFC9420.IntegerKeyedMap([5: store]),
			retention: Group.RetentionArchive(
				resumptionPskDepth: 1, messageSecretsDepth: 2, maxForwardJump: 3,
				maxSkippedKeysPerSender: 4),
			config: nil,
			exporterTree: try secretTree(leafCount: 1 << 16, 0x90))
		let membership = Group.MembershipArchive(
			treeSecretKeys: MLS.RFC9420.IntegerKeyedMap([1: try field(0xA1)]),
			pendingUpdate: MLS.RFC9420.IntegerKeyedMap([
				0: Group.PendingUpdateEntryArchive(
					publicKey: Data([0xB0]), secret: try secret(0xB1)),
				1: Group.PendingUpdateEntryArchive(
					publicKey: Data([0xB2]), secret: try secret(0xB3)),
			]),
			ownSend: Group.OwnSendArchive(
				handshakeChain: try chain(head: 2, 0xD1, skippedAt: nil),
				applicationChain: try chain(head: 5, 0xD2, skippedAt: 4)))
		let idleMembership = Group.MembershipArchive(
			treeSecretKeys: MLS.RFC9420.IntegerKeyedMap([3: try field(0xA3)]),
			pendingUpdate: nil, ownSend: nil)
		return Group.Snapshot(
			format: 2, core: core,
			memberships: MLS.RFC9420.IntegerKeyedMap([0: membership, 2: idleMembership])
		)
	}

	/// Captured at the commit before the archive types moved to the group engine.
	static let goldenHex =
		"a3000201a80042c00101427ee00242171703a4004401010101014402020202024103034404040404"
		+ "04a204444444444405444545454505a105a50042c00101445d5d5d5d02a200415101415203a20002"
		+ "01a201447070707002447171717104a202a3000301446161616102a101a200445a5a5a5a01424e4f"
		+ "03a2001b000000010000000002a107a200445a5a5a5a01424e4f06a4000101020203030408a2001a"
		+ "0001000001a201449090909002449191919102a200a300a10144a1a1a1a101a200a20041b00144b1"
		+ "b1b1b101a20041b20144b3b3b3b302a200a300020144d1d1d1d102a001a300050144d2d2d2d202a1"
		+ "04a200445a5a5a5a01424e4f02a100a10344a3a3a3a3"

	static let emptyMapsHex =
		"a3000201a80042c00101427ee00242171703a4004401010101014402020202024103034404040404"
		+ "04a204444444444405444545454505a105a50042c00101445d5d5d5d02a200415101415203a20002"
		+ "01a004a006a4000101020203030408a2001a0001000001a201449090909002449191919102a200a3"
		+ "00a10144a1a1a1a101a200a20041b00144b1b1b1b101a20041b20144b3b3b3b302a200a300020144"
		+ "d1d1d1d102a001a300050144d2d2d2d202a002a100a10344a3a3a3a3"

	/// SHA-256 of the format-2 plaintext `archive()` emits for the restored
	/// mls-rs format-1 fixture plus fixed own send, pending update, skipped-key
	/// and retired chains, and distinct retention values: pins the live-to-
	/// archive mapping, which the hand-built value above bypasses. Captured with
	/// `goldenHex`. The retention window filter is not exercised (one epoch).
	static let migratedFixtureDigest =
		"b4a68a89ab94919a357aea028d37ea75" + "1d7ca27ba9c44aec65f3a3448a9f864a"

	private static func hex(_ bytes: some Sequence<UInt8>) -> String {
		bytes.map { String(format: "%02x", $0) }.joined()
	}

	private static func plaintext(_ archive: SecretArchive) throws -> Data {
		let key = try secret(0x6B, 32)
		let sealed = try archive.seal(with: key, aad: Data())
		return try ChaChaPoly.open(
			ChaChaPoly.SealedBox(combined: sealed),
			using: SymmetricKey(data: Data(repeating: 0x6B, count: 32)))
	}

	@Test("a fully populated Snapshot encodes to the pinned format-2 bytes")
	func encodesToGoldenBytes() throws {
		let bytes = try Self.plaintext(
			try SecretArchive(encoding: try Self.fullyPopulated()))
		#expect(Self.hex(bytes) == Self.goldenHex)
	}

	@Test("the pinned format-2 bytes decode to the fully populated Snapshot")
	func goldenBytesDecode() throws {
		let bytes = try #require(Data(hexString: Self.goldenHex))
		let decoded = try SecretArchive(decodingPlaintext: bytes).decode(
			Group.Snapshot.self)
		#expect(decoded == (try Self.fullyPopulated()))
	}

	@Test(
		"empty chains, node_secrets and skipped maps match the pinned format-2 bytes both ways"
	)
	func emptyMapsMatchGoldenBytes() throws {
		var value = try Self.fullyPopulated()
		value.core.messageSecrets.entries[5]?.secretTree.nodeSecrets.entries = [:]
		value.core.messageSecrets.entries[5]?.chains.entries = [:]
		value.memberships.entries[0]?.ownSend?.applicationChain.skipped.entries = [:]
		let bytes = try Self.plaintext(try SecretArchive(encoding: value))
		#expect(Self.hex(bytes) == Self.emptyMapsHex)
		let pinned = try #require(Data(hexString: Self.emptyMapsHex))
		let decoded = try SecretArchive(decodingPlaintext: pinned).decode(
			Group.Snapshot.self)
		#expect(decoded == value)
	}

	@Test("the restored mls-rs fixture re-archives to the pinned format-2 bytes")
	func migratedFixtureArchivesToPinnedBytes() throws {
		let fixture = try VectorFile.rawBytes(
			"mls-rs-export-p256-classical", withExtension: "cbor")
		var group = try Group.restore(
			from: SecretArchive(decodingPlaintext: fixture),
			MlsRsMigrationTests.provider)
		// The fixture predates the exporter tree; install a fixed frontier so
		// `makeSnapshot` can run.
		let epoch = group.context.epoch
		group.exporterTrees[epoch] = MLS.Extensions.ExporterTree(
			restoringFrontier: [1: try Self.secret(0xE7, 32)])
		// The fixture holds one epoch, live chains with no skipped keys, and no
		// own send or pending update; add fixed state so the digest covers those
		// mappings too, with every retention field distinct.
		group.core.retention = Group.RetentionPolicy(
			resumptionPskDepth: 2, messageSecretsDepth: 3, maxForwardJump: 1_000,
			maxSkippedKeysPerSender: 900)
		let skippedChain = MLS.KeySchedule.RatchetChain(
			headGeneration: 4, headSecret: try Self.secret(0xC4, 32),
			skipped: [
				2: (
					key: try Self.secret(0xC2, 16),
					nonce: Data(repeating: 0xC3, count: 12)
				)
			])
		let retiredChain = MLS.KeySchedule.RatchetChain(
			headGeneration: 0, headSecret: nil,
			skipped: [
				9: (
					key: try Self.secret(0xC9, 16),
					nonce: Data(repeating: 0xCA, count: 12)
				)
			])
		var store = try #require(group.core.messageSecrets[epoch])
		store.chains[.init(leaf: MLS.LeafIndex(value: 1), isHandshake: true)] = skippedChain
		store.chains[.init(leaf: MLS.LeafIndex(value: 1), isHandshake: false)] =
			retiredChain
		group.core.messageSecrets[epoch] = store
		var ownSend = group.memberships[0].ownSend
		ownSend.epoch = epoch
		ownSend.handshakeChain = MLS.KeySchedule.RatchetChain(
			headGeneration: 1, headSecret: try Self.secret(0xD5, 32), skipped: [:])
		ownSend.applicationChain = MLS.KeySchedule.RatchetChain(
			headGeneration: 6, headSecret: try Self.secret(0xD6, 32), skipped: [:])
		group.memberships[0].ownSend = ownSend
		let leaf = group.memberships[0].leafIndex.value
		group.memberships[0].pendingUpdate = (
			epoch: epoch, node: 2 * leaf,
			updates: [
				(
					publicKey: MLS.HpkePublicKey(Data([0xE1])),
					secret: try MLS.HpkeSecretKey(Self.secret(0xE2, 32))
				),
				(
					publicKey: MLS.HpkePublicKey(Data([0xE3])),
					secret: try MLS.HpkeSecretKey(Self.secret(0xE4, 32))
				),
			]
		)
		let bytes = try Self.plaintext(try group.archive())
		#expect(Self.hex(SHA256.hash(data: bytes)) == Self.migratedFixtureDigest)
	}
}

extension Data {
	fileprivate init?(hexString: String) {
		guard hexString.count.isMultiple(of: 2) else { return nil }
		var bytes: [UInt8] = []
		var index = hexString.startIndex
		while index < hexString.endIndex {
			let next = hexString.index(index, offsetBy: 2)
			guard let byte = UInt8(hexString[index..<next], radix: 16) else {
				return nil
			}
			bytes.append(byte)
			index = next
		}
		self.init(bytes)
	}
}
