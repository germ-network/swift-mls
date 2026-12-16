import Crypto
import Foundation
import MLSCodec
import MLSVectorSupport
import SecretBytes
import Testing

@testable import MLSCrypto

@Suite("MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65 provider")
struct MLKEM768MLDSA65ProviderTests {
	// MARK: HPKE (KEM 0x0041)

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test("DeriveKeyPair matches hpke-pq's ML-KEM-768 ikmR → (skRm seed, pkRm)")
	func deriveKeyPairMatchesHpkePqVector() throws {
		Issue.record("pending")
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test("Decap matches hpke-pq's ML-KEM-768 enc → shared_secret")
	func decapsulationMatchesHpkePqVector() throws {
		Issue.record("pending")
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test(
		"seal and open interoperate with an independent base-mode HPKE under the literal suite_id HPKE‖0041‖0002‖0002, non-empty info and aad"
	)
	func sealOpenMatchIndependentLiteralSuiteID() throws {
		Issue.record("pending")
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test("seal/open round-trips for generated and derived key pairs")
	func sealOpenRoundTrips() throws {
		Issue.record("pending")
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test(
		"open fails for a tampered ciphertext, a tampered or wrong-length enc, or another key"
	)
	func openRejectsTamperingAndWrongKey() throws {
		Issue.record("pending")
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test("a secret key whose public-key hash does not match its seed fails to load")
	func openRejectsMismatchedIntegrityHash() throws {
		Issue.record("pending")
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test("a public key of the wrong length is rejected at validation and seal")
	func rejectsMalformedPublicKey() throws {
		Issue.record("pending")
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test(
		"a right-length public key failing the ML-KEM encapsulation-key check is rejected at validation and seal"
	)
	func rejectsOutOfRangePublicKeyCoefficients() throws {
		Issue.record("pending")
	}

	// MARK: Signatures (ML-DSA-65)

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test("sign/verify round-trips from a 32-byte seed and the encoded public key")
	func signVerifyRoundTrips() throws {
		Issue.record("pending")
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test(
		"signatures are pure ML-DSA with an empty context, and verify rejects a non-empty-context signature"
	)
	func signaturesUseEmptyContext() throws {
		Issue.record("pending")
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test("verify returns false for tampered content or signature")
	func verifyRejectsTampering() throws {
		Issue.record("pending")
	}

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test(
		"malformed keys throw: a wrong-length public key on verify, a wrong-length seed on sign"
	)
	func malformedKeysThrow() throws {
		Issue.record("pending")
	}

	// MARK: Offering

	@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
	@Test(
		"SwiftCryptoProvider offers 0x0021 with suite-7 symmetric sizes and a 96-byte HPKE secret key"
	)
	func offeredWithExpectedSizes() throws {
		Issue.record("pending")
	}

	@Test(
		"every suite SwiftCryptoProvider lists resolves, and 0x0021 is listed exactly when it resolves"
	)
	func supportedListMatchesDispatch() throws {
		Issue.record("pending")
	}
}
