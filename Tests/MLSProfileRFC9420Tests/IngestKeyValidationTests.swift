import Foundation
import MLSCodec
import MLSCrypto
import MLSTreeKEM
import Testing

@testable import MLSProfileRFC9420

/// Every HPKE public key that enters group state from outside -- a KeyPackage's
/// `init_key` and leaf key, an Update's leaf key, an UpdatePath's leaf and node
/// keys, every node of a joined tree, the creator's own leaf -- passes the
/// suite's `validateHpkePublicKey` on arrival, and the send side refuses the
/// same keys before signing anything, so a malformed key fails where it arrives
/// instead of in some later committer's `hpkeSeal`. Library policy, not an
/// RFC 9420 rule (see `MLS.CipherSuiteProvider.validateHpkePublicKey`).
@Suite("HPKE public keys are validated where they enter group state")
struct IngestKeyValidationTests {
	static let provider = ProposalValidationTests.provider

	/// The all-zero X25519 u-coordinate: 32 bytes, so it passes every length
	/// check, but small-order, so suite 1 rejects it.
	static let invalidKey = MLS.HpkePublicKey(Data(count: 32))

	/// `CryptoError` is not `Equatable`, and `throws: MLS.CryptoError.self`
	/// would also accept a decap or signature failure, so every test here
	/// matches the exact case.
	static func expectInvalidPublicKey(
		sourceLocation: SourceLocation = #_sourceLocation,
		_ body: () throws -> Void
	) {
		Issue.record("unimplemented", sourceLocation: sourceLocation)
	}

	// MARK: KeyPackage (Add)

	@Test("receiving an Add whose KeyPackage init_key is invalid is rejected")
	func receivingRejectsAddWithInvalidInitKey() throws {
		Issue.record("unimplemented")
	}

	@Test("receiving an Add whose KeyPackage leaf encryption_key is invalid is rejected")
	func receivingRejectsAddWithInvalidLeafKey() throws {
		Issue.record("unimplemented")
	}

	@Test("committing an Add whose init_key is invalid is refused before any signature")
	func committingRefusesAddWithInvalidInitKeyBeforeSigning() throws {
		Issue.record("unimplemented")
	}

	@Test("committing an Add whose leaf encryption_key is invalid is refused")
	func committingRefusesAddWithInvalidLeafKey() throws {
		Issue.record("unimplemented")
	}

	/// An order guard: green before the key check exists, and kept green by it.
	@Test("a KeyPackage with a bad signature and an invalid key fails for its signature")
	func keyPackageSignatureCheckedBeforeKeys() throws {
		Issue.record("unimplemented")
	}

	// MARK: Update

	@Test("receiving a commit of an Update whose leaf encryption_key is invalid is rejected")
	func receivingRejectsUpdateWithInvalidKey() throws {
		Issue.record("unimplemented")
	}

	@Test("committing an Update with an invalid leaf key is refused before any signature")
	func committingRefusesUpdateWithInvalidKeyBeforeSigning() throws {
		Issue.record("unimplemented")
	}

	// MARK: UpdatePath, receive

	@Test("receiving a commit whose UpdatePath leaf key is invalid is rejected")
	func receivingRejectsPathWithInvalidLeafKey() throws {
		Issue.record("unimplemented")
	}

	@Test("receiving a commit whose UpdatePath node key is invalid is rejected")
	func receivingRejectsPathWithInvalidNodeKey() throws {
		Issue.record("unimplemented")
	}

	// MARK: UpdatePath, send

	@Test("committing with an invalid CommitRandomness leaf key is refused")
	func committingRefusesInvalidPathLeafKey() throws {
		Issue.record("unimplemented")
	}

	@Test("a refused invalid path leaf key never requests a leaf signature")
	func refusedInvalidPathLeafKeyRequestsNoLeafSignature() throws {
		Issue.record("unimplemented")
	}

	// MARK: Join

	/// A tree this library joins today: parent hashes, leaf signature and
	/// GroupInfo re-signed around the invalid key, which the joiner never
	/// derives.
	@Test("joining a self-consistent tree with an invalid parent key is rejected")
	func joiningRejectsSelfConsistentTreeWithInvalidParentKey() throws {
		Issue.record("unimplemented")
	}

	@Test("joining a tree with an invalid leaf encryption_key is rejected")
	func joiningRejectsTreeWithInvalidLeafKey() throws {
		Issue.record("unimplemented")
	}

	@Test("joining validates each non-blank node's key exactly once")
	func joiningValidatesEachNonBlankNodeKeyOnce() throws {
		Issue.record("unimplemented")
	}

	// MARK: Create

	@Test("creating a group from a leaf whose encryption_key is invalid is refused")
	func creatingRefusesLeafWithInvalidKey() throws {
		Issue.record("unimplemented")
	}
}
