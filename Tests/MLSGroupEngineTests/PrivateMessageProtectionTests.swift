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
	/// A sealed body opens to the same bytes under the same key, sender data
	/// included, on suite 1 (SHA-256) and suite 5 (SHA-512).
	@Test(
		.disabled("contract skeleton"),
		arguments: [MLS.CipherSuite.curve25519Aes128, .p521Aes256])
	func sealOpenRoundTrip(suite: MLS.CipherSuite) throws {}

	/// A non-zero byte after the decoded body is rejected as `paddingNotZero`.
	@Test(.disabled("contract skeleton"))
	func nonZeroPaddingRejected() throws {}

	/// The reuse guard is XORed into the content nonce: two seals that differ
	/// only in reuse guard produce different ciphertexts.
	@Test(.disabled("contract skeleton"))
	func reuseGuardChangesCiphertext() throws {}

	/// Tampered encrypted sender data fails to open.
	@Test(.disabled("contract skeleton"))
	func tamperedSenderDataFails() throws {}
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
