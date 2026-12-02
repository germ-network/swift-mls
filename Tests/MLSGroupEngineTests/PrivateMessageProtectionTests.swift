import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSGroupEngine
import MLSKeySchedule
import MLSSecretTree
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes
import Testing

/// The private-message seal/open mechanism every profile shares, exercised
/// without any profile's wire types.
@Suite struct PrivateEnvelopeTests {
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
		) throws -> MLS.GroupEngine.PrivateEnvelope {
			try MLS.GroupEngine.sealEnvelope(
				provider, key: key, nonce: nonce,
				senderData: senderData ?? self.senderData,
				senderDataSecret: senderDataSecret,
				groupID: Data("group".utf8), epoch: 5, contentType: .application,
				authenticatedData: Data("aad".utf8),
				body: body, paddingLength: paddingLength)
		}

		func open(
			_ envelope: MLS.GroupEngine.PrivateEnvelope, bodyLength: Int
		) throws -> Data {
			try MLS.GroupEngine.openContent(
				provider, envelope, senderData: senderData, key: key, nonce: nonce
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
			fixture.provider, envelope, senderDataSecret: fixture.senderDataSecret)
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
				fixture.provider, envelope,
				senderDataSecret: fixture.senderDataSecret)
		}
	}
}

/// Receive-side ratchet consumption and the shared private-receive order on
/// `Core`, over a profile that is not RFC 9420.
@Suite struct PrivateReceiveOrderTests {
	/// Forged sender data over garbage ciphertext fails at the content AEAD
	/// and consumes nothing: the real message at that generation still opens.
	@Test(.disabled("contract skeleton"))
	func forgedSenderDataConsumesNothing() throws {}

	/// A message naming a local leaf throws `cannotDecryptOwnMessage`, and
	/// neither ratchet chain for that leaf exists afterwards.
	@Test(.disabled("contract skeleton"))
	func ownLeafRefusedBeforeDerivation() throws {}

	/// A sender leaf blank in the message's epoch throws `blankSenderLeaf`,
	/// and neither ratchet chain for that leaf exists afterwards.
	@Test(.disabled("contract skeleton"))
	func blankSenderLeafRefusedBeforeDerivation() throws {}

	/// A generation more than `maxForwardJump` past the head is refused.
	@Test(.disabled("contract skeleton"))
	func generationJumpBounded() throws {}

	/// Skipping more than `maxSkippedKeysPerSender` generations is refused.
	@Test(.disabled("contract skeleton"))
	func skippedKeyCapEnforced() throws {}

	/// A generation already consumed, from the head or the skipped cache,
	/// is refused as `generationAlreadyConsumed`.
	@Test(.disabled("contract skeleton"))
	func consumedGenerationRejected() throws {}

	/// The first own send seeds both own ratchets from one leaf secret, and a
	/// send in a new epoch starts from a fresh, unseeded state.
	@Test(.disabled("contract skeleton"))
	func ownSendSeedsBothChainsAndResetsAcrossEpoch() throws {}

	/// After a real open has bootstrapped a sender's chain, a failed content
	/// AEAD leaves its head generation and skipped keys unchanged.
	@Test(.disabled("contract skeleton"))
	func failedOpenLeavesRatchetUntouched() throws {}
}
