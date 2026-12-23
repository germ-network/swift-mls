import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSKeySchedule
import MLSSecretTree
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes
import Testing

@testable import MLSGroupEngine

/// The private-message seal/open mechanism every profile shares, exercised
/// without any profile's wire types.
@Suite struct PrivateMessageSealTests {
	private struct Fixture {
		let provider: any MLS.CipherSuiteProvider
		let key: Data
		let nonce: Data
		let senderDataSecret: Data
		let senderData = MLS.Framing.SenderData(
			leafIndex: MLS.LeafIndex(value: 3), generation: 7,
			reuseGuard: MLS.Framing.ReuseGuard(Data([1, 2, 3, 4])))

		init(_ suite: MLS.CipherSuite) throws {
			provider = try #require(
				SwiftCryptoProvider().cipherSuiteProvider(for: suite))
			key = Data(repeating: 0x11, count: provider.aeadKeySize)
			nonce = Data(repeating: 0x22, count: provider.aeadNonceSize)
			senderDataSecret = Data(repeating: 0x33, count: provider.hashSize)
		}

		func seal(
			_ body: Data, paddingLength: Int = 0,
			senderData: MLS.Framing.SenderData? = nil
		) throws -> MLS.PrivateMessage {
			try MLS.GroupEngine.sealPrivateMessage(
				provider, key: key, nonce: nonce,
				senderData: senderData ?? self.senderData,
				senderDataSecret: senderDataSecret,
				groupID: Data("group".utf8), epoch: 5, contentType: .application,
				authenticatedData: Data("aad".utf8),
				body: body, paddingLength: paddingLength)
		}

		func open(
			_ envelope: MLS.PrivateMessage, bodyLength: Int
		) throws -> Data {
			try MLS.GroupEngine.openContent(
				provider, from: envelope, senderData: senderData, key: key,
				nonce: nonce
			) { try Data($0.readBytes(bodyLength)) }
		}
	}

	private static let body = Data("a signed body".utf8)

	/// A sealed body opens to the same bytes under the same key, sender data
	/// included, on suite 1 (SHA-256) and suite 5 (SHA-512).
	@Test(arguments: [MLS.CipherSuite.curve25519Aes128, .p521Aes256])
	func sealOpenRoundTrip(suite: MLS.CipherSuite) throws {
		let fixture = try Fixture(suite)
		let envelope = try fixture.seal(Self.body, paddingLength: 5)
		#expect(envelope.groupID == Data("group".utf8))
		#expect(envelope.epoch == 5)
		#expect(envelope.contentType == .application)
		#expect(envelope.authenticatedData == Data("aad".utf8))

		let senderData = try MLS.GroupEngine.openSenderData(
			fixture.provider, from: envelope, senderDataSecret: fixture.senderDataSecret
		)
		#expect(senderData == fixture.senderData)
		#expect(try fixture.open(envelope, bodyLength: Self.body.count) == Self.body)
		let unpadded = try fixture.seal(Self.body)
		#expect(envelope.ciphertext.count == unpadded.ciphertext.count + 5)
	}

	/// A non-zero byte after the decoded body is rejected as `paddingNotZero`.
	@Test func nonZeroPaddingRejected() throws {
		let fixture = try Fixture(.curve25519Aes128)
		let zeroPadded = try fixture.seal(Self.body, paddingLength: 3)
		#expect(try fixture.open(zeroPadded, bodyLength: Self.body.count) == Self.body)

		let dirty = try fixture.seal(Self.body + Data([0, 0, 1]))
		#expect(throws: MLS.FramingError.paddingNotZero) {
			try fixture.open(dirty, bodyLength: Self.body.count)
		}
	}

	/// The reuse guard is XORed into the content nonce: two seals that differ
	/// only in reuse guard produce different ciphertexts.
	@Test func reuseGuardChangesCiphertext() throws {
		let fixture = try Fixture(.curve25519Aes128)
		let other = MLS.Framing.SenderData(
			leafIndex: fixture.senderData.leafIndex,
			generation: fixture.senderData.generation,
			reuseGuard: MLS.Framing.ReuseGuard(Data([9, 9, 9, 9])))
		let first = try fixture.seal(Self.body)
		let second = try fixture.seal(Self.body, senderData: other)
		#expect(first.ciphertext != second.ciphertext)
		#expect(throws: (any Error).self) {
			try fixture.open(second, bodyLength: Self.body.count)
		}
	}

	/// Tampered encrypted sender data fails to open.
	@Test func tamperedSenderDataFails() throws {
		let fixture = try Fixture(.curve25519Aes128)
		var envelope = try fixture.seal(Self.body)
		var tampered = Data(envelope.encryptedSenderData)
		tampered[tampered.startIndex] ^= 0x01
		envelope.encryptedSenderData = tampered
		#expect(throws: (any Error).self) {
			try MLS.GroupEngine.openSenderData(
				fixture.provider, from: envelope,
				senderDataSecret: fixture.senderDataSecret)
		}
	}
}

/// Receive-side ratchet consumption and the shared private-receive order on
/// `Core`, over a profile that is not RFC 9420.
@Suite struct PrivateReceiveOrderTests {
	private typealias Core = MLS.GroupEngine.Core<SyntheticProjection>
	private typealias ChainKey = MLS.GroupEngine.MessageSecrets.ChainKey

	private static let provider = SwiftCryptoProvider().cipherSuiteProvider(
		for: .curve25519Aes128)!
	private static let senderDataSecret = Data(repeating: 0x33, count: 32)
	private static let body = Data("a signed body".utf8)
	private static let guardBytes = MLS.Framing.ReuseGuard(Data(repeating: 0, count: 4))
	private static let remote = MLS.LeafIndex(value: 1)
	private static let local = MLS.LeafIndex(value: 0)

	private static func context(epoch: UInt64) -> MLS.GroupContext {
		MLS.GroupContext(
			version: .mls10, cipherSuite: .curve25519Aes128, groupID: syntheticGroupID,
			epoch: epoch, treeHash: Data([0xAA]), confirmedTranscriptHash: Data([0xBB]),
			extensions: [])
	}

	/// Every party built from the same inputs shares epoch secrets, so one
	/// party's `seal` is another's `openPrivate`.
	private static func core(
		leaves: [SyntheticLeaf?]? = nil, epochs: [UInt64] = [1],
		retention: MLS.RetentionPolicy = MLS.RetentionPolicy()
	) throws -> Core {
		let tree = try syntheticTree(
			leaves ?? [syntheticLeaf("a", at: 0), syntheticLeaf("b", at: 1)])
		var core = Core(
			context: context(epoch: epochs[0]), tree: tree,
			memberViews: try syntheticMembers(of: tree),
			interimTranscriptHash: Data([0xCC]),
			epoch: MLS.EpochSecrets(
				restoringInitSecret: try SecretBytes(
					bytes: Data(repeating: 0x01, count: 32)),
				exporterSecret: try SecretBytes(
					bytes: Data(repeating: 0x02, count: 32)),
				epochAuthenticator: Data(repeating: 0x03, count: 32),
				membershipKey: try SecretBytes(
					bytes: Data(repeating: 0x04, count: 32))),
			retention: retention, resumptionPsks: [:], messageSecrets: [:],
			exporterTrees: [:])
		for epoch in epochs {
			try core.installMessageSecrets(
				context: context(epoch: epoch), senderDataSecret: senderDataSecret,
				encryptionSecret: Data(repeating: UInt8(epoch) &+ 0x40, count: 32),
				applicationExportSecret: Data(repeating: 0x77, count: 32))
		}
		return core
	}

	private static func membership(_ leaf: MLS.LeafIndex) -> MLS.Membership {
		MLS.Membership(leafIndex: leaf, secretKeys: [:])
	}

	/// `count` consecutive messages from `leaf`, sealed by a sender that shares
	/// this group's secrets.
	private static func messages(
		from leaf: MLS.LeafIndex, count: Int, leaves: [SyntheticLeaf?]? = nil,
		contentType: MLS.ContentType = .application
	) throws -> [MLS.PrivateMessage] {
		var sender = try core(leaves: leaves)
		var member = membership(leaf)
		return try (0..<count).map { _ in
			try sender.seal(
				body, as: &member, epoch: 1, contentType: contentType,
				authenticatedData: Data(),
				reuseGuard: Self.guardBytes,
				paddingLength: 0, provider)
		}
	}

	/// Sender data naming (`leaf`, `generation`) sealed under the group's real
	/// sender-data secret, over a ciphertext that was not made with the real key.
	private static func forged(
		leaf: MLS.LeafIndex, generation: UInt32
	) throws -> MLS.PrivateMessage {
		try MLS.GroupEngine.sealPrivateMessage(
			provider, key: Data(repeating: 0xEE, count: 16),
			nonce: Data(repeating: 0xEE, count: 12),
			senderData: MLS.Framing.SenderData(
				leafIndex: leaf, generation: generation,
				reuseGuard: Self.guardBytes),
			senderDataSecret: senderDataSecret, groupID: syntheticGroupID, epoch: 1,
			contentType: .application, authenticatedData: Data(), body: body,
			paddingLength: 0)
	}

	private static func open(
		_ receiver: inout Core, _ envelope: MLS.PrivateMessage,
		localLeaves: [MLS.LeafIndex] = [local],
		verify: (Core.OpenedPrivateMessage<Data>) throws -> Void = { _ in }
	) throws -> Core.OpenedPrivateMessage<Data> {
		try receiver.openPrivate(
			envelope, localLeaves: localLeaves, provider,
			decode: { try Data($0.readBytes(body.count)) },
			verify: {
				try verify($0)
				return $0
			})
	}

	private static func chain(
		_ core: Core, leaf: MLS.LeafIndex, isHandshake: Bool = false
	) -> MLS.KeySchedule.RatchetChain? {
		core.messageSecrets[1]?.chains[ChainKey(leaf: leaf, isHandshake: isHandshake)]
	}

	private static func derive(
		_ core: Core, generation: UInt32, leaf: MLS.LeafIndex = remote
	) throws -> MLS.GroupEngine.MessageSecrets {
		try core.deriveReceiveKey(
			epoch: 1, leaf: leaf, generation: generation, isHandshake: false, provider
		).advanced
	}

	/// Forged sender data over garbage ciphertext fails at the content AEAD
	/// and consumes nothing: the real message at that generation still opens.
	@Test func forgedSenderDataConsumesNothing() throws {
		let real = try Self.messages(from: Self.remote, count: 1)[0]
		var receiver = try Self.core()
		#expect(throws: (any Error).self) {
			try Self.open(&receiver, try Self.forged(leaf: Self.remote, generation: 0))
		}
		#expect(Self.chain(receiver, leaf: Self.remote) == nil)

		let opened = try Self.open(&receiver, real)
		#expect(opened.body == Self.body)
		#expect(opened.senderData.leafIndex == Self.remote)
		#expect(Self.chain(receiver, leaf: Self.remote)?.headGeneration == 1)
	}

	@Test func failedVerificationConsumesNothing() throws {
		let real = try Self.messages(from: Self.remote, count: 1)[0]
		var receiver = try Self.core()
		let before = try #require(receiver.messageSecrets[1])
		#expect(throws: MLS.CryptoError.self) {
			try Self.open(&receiver, real) { _ in
				throw MLS.CryptoError.signatureVerificationFailed
			}
		}
		let after = try #require(receiver.messageSecrets[1])
		#expect(after.chains.isEmpty)
		#expect(after.tree.nodeSecrets == before.tree.nodeSecrets)
		#expect(try Self.open(&receiver, real).body == Self.body)
	}

	/// A message naming a local leaf throws `cannotDecryptOwnMessage`, and
	/// neither ratchet chain for that leaf exists afterwards.
	@Test func ownLeafRefusedBeforeDerivation() throws {
		let message = try Self.messages(from: Self.remote, count: 1)[0]
		var receiver = try Self.core()
		#expect(throws: MLS.GroupError.cannotDecryptOwnMessage) {
			try Self.open(&receiver, message, localLeaves: [Self.local, Self.remote])
		}
		#expect(Self.chain(receiver, leaf: Self.remote) == nil)
		#expect(Self.chain(receiver, leaf: Self.remote, isHandshake: true) == nil)
	}

	/// A sender leaf blank in the message's epoch throws `blankSenderLeaf`,
	/// and neither ratchet chain for that leaf exists afterwards.
	@Test func blankSenderLeafRefusedBeforeDerivation() throws {
		let leaves = [syntheticLeaf("a", at: 0), nil, syntheticLeaf("c", at: 2)]
		let message = try Self.messages(from: Self.remote, count: 1, leaves: leaves)[0]
		var receiver = try Self.core(leaves: leaves)
		#expect(throws: MLS.GroupError.blankSenderLeaf) {
			try Self.open(&receiver, message)
		}
		#expect(Self.chain(receiver, leaf: Self.remote) == nil)
		#expect(Self.chain(receiver, leaf: Self.remote, isHandshake: true) == nil)
	}

	/// A generation more than `maxForwardJump` past the head is refused.
	@Test func generationJumpBounded() throws {
		let receiver = try Self.core(
			retention: MLS.RetentionPolicy(
				maxForwardJump: 4, maxSkippedKeysPerSender: 100))
		#expect(
			throws: MLS.GroupError.generationJumpTooLarge(requested: 5, head: 0)
		) {
			try Self.derive(receiver, generation: 5)
		}
		#expect(Self.chain(receiver, leaf: Self.remote) == nil)
		_ = try Self.derive(receiver, generation: 4)
	}

	/// Skipping more than `maxSkippedKeysPerSender` generations is refused.
	@Test func skippedKeyCapEnforced() throws {
		let receiver = try Self.core(
			retention: MLS.RetentionPolicy(
				maxForwardJump: 10, maxSkippedKeysPerSender: 3))
		#expect(throws: MLS.GroupError.tooManySkippedKeys(leaf: Self.remote)) {
			try Self.derive(receiver, generation: 4)
		}
		_ = try Self.derive(receiver, generation: 3)
	}

	/// A generation already consumed, from the head or the skipped cache,
	/// is refused as `generationAlreadyConsumed`.
	@Test func consumedGenerationRejected() throws {
		var receiver = try Self.core()
		receiver.messageSecrets[1] = try Self.derive(receiver, generation: 2)
		#expect(throws: MLS.GroupError.generationAlreadyConsumed(generation: 2)) {
			try Self.derive(receiver, generation: 2)
		}

		receiver.messageSecrets[1] = try Self.derive(receiver, generation: 0)
		#expect(throws: MLS.GroupError.generationAlreadyConsumed(generation: 0)) {
			try Self.derive(receiver, generation: 0)
		}
		_ = try Self.derive(receiver, generation: 1)
	}

	/// The first own send seeds both own ratchets from one leaf secret, and a
	/// send in a new epoch starts from a fresh, unseeded state.
	@Test func ownSendSeedsBothChainsAndResetsAcrossEpoch() throws {
		var core = try Self.core(epochs: [1, 2])
		var member = Self.membership(Self.local)
		func send(_ type: MLS.ContentType, epoch: UInt64) throws -> UInt32 {
			let envelope = try core.seal(
				Self.body, as: &member, epoch: epoch, contentType: type,
				authenticatedData: Data(),
				reuseGuard: Self.guardBytes,
				paddingLength: 0, Self.provider)
			return try MLS.GroupEngine.openSenderData(
				Self.provider, from: envelope,
				senderDataSecret: Self.senderDataSecret
			).generation
		}

		#expect(try send(.application, epoch: 1) == 0)
		#expect(member.ownSend.epoch == 1)
		#expect(member.ownSend.applicationChain?.headGeneration == 1)
		#expect(member.ownSend.handshakeChain?.headGeneration == 0)

		#expect(try send(.application, epoch: 1) == 1)
		#expect(try send(.proposal, epoch: 1) == 0)
		#expect(member.ownSend.applicationChain?.headGeneration == 2)
		#expect(member.ownSend.handshakeChain?.headGeneration == 1)

		#expect(try send(.application, epoch: 2) == 0)
		#expect(member.ownSend.epoch == 2)
		#expect(member.ownSend.applicationChain?.headGeneration == 1)
		#expect(member.ownSend.handshakeChain?.headGeneration == 0)
	}

	/// After a real open has bootstrapped a sender's chain, a failed content
	/// AEAD leaves its head generation and skipped keys unchanged.
	@Test func failedOpenLeavesRatchetUntouched() throws {
		let real = try Self.messages(from: Self.remote, count: 4)
		var receiver = try Self.core()
		_ = try Self.open(&receiver, real[0])
		_ = try Self.open(&receiver, real[3])
		let before = try #require(Self.chain(receiver, leaf: Self.remote))
		#expect(before.headGeneration == 4)
		#expect(Set(before.skipped.keys) == [1, 2])

		for generation: UInt32 in [1, 5] {
			#expect(throws: (any Error).self) {
				try Self.open(
					&receiver,
					try Self.forged(leaf: Self.remote, generation: generation))
			}
			let after = try #require(Self.chain(receiver, leaf: Self.remote))
			#expect(after.headGeneration == 4)
			#expect(Set(after.skipped.keys) == [1, 2])
		}
		#expect(try Self.open(&receiver, real[1]).body == Self.body)
	}

	/// A send whose next generation would be the last representable one is
	/// refused rather than wrapping the ratchet.
	@Test func sendGenerationExhausted() throws {
		var core = try Self.core()
		var member = Self.membership(Self.local)
		member.ownSend = MLS.Membership.OwnSendState(epoch: 1)
		member.ownSend.applicationChain = MLS.KeySchedule.RatchetChain(
			headGeneration: .max, headSecret: nil)
		#expect(throws: MLS.GroupError.sendGenerationExhausted) {
			try core.seal(
				Self.body, as: &member, epoch: 1, contentType: .application,
				authenticatedData: Data(), reuseGuard: Self.guardBytes,
				paddingLength: 0, Self.provider)
		}
	}

	/// A message for another group is refused before anything is opened.
	@Test func foreignGroupRefused() throws {
		var message = try Self.messages(from: Self.remote, count: 1)[0]
		message.groupID = Data("other".utf8)
		var receiver = try Self.core()
		#expect(throws: MLS.GroupError.wrongGroup) { try Self.open(&receiver, message) }
		#expect(Self.chain(receiver, leaf: Self.remote) == nil)
	}

	/// `seal` pads once: a padded body's ciphertext is exactly that many
	/// bytes longer than an unpadded one.
	@Test func sealPadsOnce() throws {
		var core = try Self.core()
		var member = Self.membership(Self.local)
		func seal(_ paddingLength: Int) throws -> MLS.PrivateMessage {
			try core.seal(
				Self.body, as: &member, epoch: 1, contentType: .application,
				authenticatedData: Data(), reuseGuard: Self.guardBytes,
				paddingLength: paddingLength, Self.provider)
		}
		#expect(try seal(7).ciphertext.count == seal(0).ciphertext.count + 7)
	}
}
