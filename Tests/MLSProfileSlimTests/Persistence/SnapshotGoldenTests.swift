import Crypto
import Foundation
import MLSCodec
import MLSCrypto
import MLSGroupEngine
import MLSVocabulary
import SecretBytes
import Testing

@testable import MLSProfileSlim

/// Byte-pins the Slim snapshot encoding (spec/snapshot-slim.md), so a
/// renamed, renumbered or text-keyed field fails here even when value round
/// trips still pass. The value is hand-built with fixed bytes: the encoder
/// does not validate content.
@Suite struct SnapshotGoldenTests {
	typealias Engine = MLS.GroupEngine
	typealias Map<Value> = MLS.GroupEngine.IntegerKeyedMap<Value>

	private static func secret(_ byte: UInt8, _ count: Int = 4) throws -> SecretBytes {
		try SecretBytes(bytes: Data(repeating: byte, count: count))
	}

	private static func field(_ byte: UInt8) throws -> SecretField<SecretBytes> {
		SecretField(wrappedValue: try secret(byte))
	}

	private static func chain(head: UInt64, _ byte: UInt8?, skippedAt generation: UInt64?)
		throws -> Engine.ChainArchive
	{
		var skipped: [UInt64: Engine.SkippedKeyArchive] = [:]
		if let generation {
			skipped[generation] = Engine.SkippedKeyArchive(
				key: try secret(0x5A), nonce: Data([0x4E, 0x4F]))
		}
		return Engine.ChainArchive(
			headGeneration: head, headSecret: try byte.map { try field($0) },
			skipped: Map(skipped))
	}

	private static func secretTree(leafCount: UInt32, _ byte: UInt8) throws
		-> Engine.SecretTreeStateArchive
	{
		Engine.SecretTreeStateArchive(
			leafCount: leafCount,
			nodeSecrets: Map([1: try field(byte), 2: try field(byte + 1)]))
	}

	/// Every section populated, with a non-empty objects carrier.
	private static func fullyPopulated() throws -> MLS.Slim.Group.Snapshot {
		let store = Engine.MessageSecretStoreArchive(
			groupContext: Data([0xC0, 0x01]),
			senderDataSecret: try secret(0x5D),
			signatureKeys: Map([0: Data([0x51]), 1: Data([0x52])]),
			secretTree: try secretTree(leafCount: 2, 0x70),
			chains: Map([
				2: try chain(head: 3, 0x61, skippedAt: 1),
				3: try chain(head: 1 << 32, nil, skippedAt: 7),
			]))
		let core = Engine.CoreArchive(
			groupContext: Data([0xC0, 0x01]),
			ratchetTree: Data([0x7E, 0xE0]),
			interimTranscriptHash: Data([0x17, 0x17]),
			epochSecrets: Engine.EpochSecretsArchive(
				initSecret: try secret(0x01), exporterSecret: try secret(0x02),
				epochAuthenticator: Data([0x03]), membershipKey: try secret(0x04)),
			resumptionPsks: Map([4: try field(0x44), 5: try field(0x45)]),
			messageSecrets: Map([5: store]),
			retention: Engine.RetentionArchive(
				resumptionPskDepth: 1, messageSecretsDepth: 2, maxForwardJump: 3,
				maxSkippedKeysPerSender: 4),
			config: nil,
			exporterTree: try secretTree(leafCount: 1 << 16, 0x90))
		let localClient = Engine.LocalClientArchive(
			treeSecretKeys: Map([1: try field(0xA1)]),
			pendingUpdate: Map([
				0: Engine.PendingUpdateEntryArchive(
					publicKey: Data([0xB0]), secret: try secret(0xB1)),
				1: Engine.PendingUpdateEntryArchive(
					publicKey: Data([0xB2]), secret: try secret(0xB3)),
			]),
			ownSend: Engine.OwnSendArchive(
				handshakeChain: try chain(head: 2, 0xD1, skippedAt: nil),
				applicationChain: try chain(head: 5, 0xD2, skippedAt: 4)))
		let objects = MLS.Slim.LargeObjectCarrier(
			hpkePublicKeys: [MLS.HpkePublicKey(Data([0xF1]))],
			signaturePublicKeys: [MLS.SignaturePublicKey(Data([0xF2]))],
			credentials: [.basic(identity: Data([0xF3]))],
			signatures: [MLS.Slim.Signature(Data([0xF4]))])
		return MLS.Slim.Group.Snapshot(
			format: MLS.Slim.Group.snapshotFormat, core: core, leafIndex: 2,
			localClient: localClient, objects: try objects.mlsEncoded())
	}

	private static let goldenHex =
		"a5001a0001000101a80042c00101427ee00242171703a40044010101010144020202020241030344"
		+ "0404040404a204444444444405444545454505a105a50042c00101445d5d5d5d02a2004151014152"
		+ "03a2000201a201447070707002447171717104a202a3000301446161616102a101a200445a5a5a5a"
		+ "01424e4f03a2001b000000010000000002a107a200445a5a5a5a01424e4f06a40001010202030304"
		+ "08a2001a0001000001a2014490909090024491919191020203a300a10144a1a1a1a101a200a20041"
		+ "b00144b1b1b1b101a20041b20144b3b3b3b302a200a300020144d1d1d1d102a001a300050144d2d2"
		+ "d2d202a104a200445a5a5a5a01424e4f044f0201f10201f204000101f3000201f4"

	private static func hex(_ bytes: some Sequence<UInt8>) -> String {
		bytes.map { String(format: "%02x", $0) }.joined()
	}

	private static func plaintext(_ archive: SecretArchive) throws -> Data {
		let sealed = try archive.seal(with: try secret(0x6B, 32), aad: Data())
		return try ChaChaPoly.open(
			ChaChaPoly.SealedBox(combined: sealed),
			using: SymmetricKey(data: Data(repeating: 0x6B, count: 32)))
	}

	/// A fully populated snapshot encodes to the pinned bytes, and the pinned
	/// bytes decode to it.
	@Test func goldenBytesPinned() throws {
		let value = try Self.fullyPopulated()
		let bytes = try Self.plaintext(try SecretArchive(encoding: value))
		#expect(Self.hex(bytes) == Self.goldenHex)
		let decoded = try SecretArchive(decodingPlaintext: Data(hex: Self.goldenHex))
			.decode(MLS.Slim.Group.Snapshot.self)
		#expect(decoded == value)
	}
}
