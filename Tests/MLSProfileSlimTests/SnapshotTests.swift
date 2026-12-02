import Foundation
import MLSCodec
import MLSCrypto
import MLSGroupEngine
import MLSVocabulary
import SecretBytes
import Testing

@testable import MLSProfileSlim

/// A Slim group survives archive and restore at every point of its
/// lifecycle: the restored group re-archives to the same snapshot, holds the
/// same member views, context, missing keys and tree objects, and keeps
/// working.
@Suite struct SnapshotTests {
	typealias Slim = MLS.Slim

	// MARK: Round trip at each lifecycle point

	/// A freshly created one-member group round-trips.
	@Test func roundTripAfterCreate() throws {
		Issue.record("pending")
	}

	/// Both sides of an Add by KeyPackage round-trip.
	@Test func roundTripAfterAdd() throws {
		Issue.record("pending")
	}

	/// A three-member group round-trips after a Remove leaves a blank leaf.
	@Test func roundTripThreeMemberAfterRemove() throws {
		Issue.record("pending")
	}

	/// A group round-trips after a commit with an external PSK.
	@Test func roundTripAfterExternalPsk() throws {
		Issue.record("pending")
	}

	/// A group round-trips after a commit with a resumption PSK, keeping the
	/// retained resumption secrets.
	@Test func roundTripAfterResumptionPsk() throws {
		Issue.record("pending")
	}

	/// A group round-trips after a commit that rotates the committer's
	/// signature key, keeping the new key and credential in the roster.
	@Test func roundTripAfterSignatureRotation() throws {
		Issue.record("pending")
	}

	/// A receiver with HPKE keys trimmed from its carrier stays exactly as
	/// unresolved after restore, and round-trips again after a late supply.
	@Test func roundTripTrimmedReceiverBeforeAndAfterSupply() throws {
		Issue.record("pending")
	}

	/// A member with two outstanding Updates by reference round-trips with
	/// both pending key pairs.
	@Test func roundTripWithPendingUpdate() throws {
		Issue.record("pending")
	}

	/// A group whose custom proposal its classifier reads as an Add
	/// round-trips, and the restored receiver, given the same classifier and
	/// post-commit check, runs both on the next commit.
	@Test func roundTripAfterCustomAdd() throws {
		Issue.record("pending")
	}

	/// Own send ratchets, skipped keys and a retained prior epoch survive a
	/// round trip after application messages.
	@Test func roundTripAfterApplicationMessages() throws {
		Issue.record("pending")
	}

	/// The round trip holds for every hash length the tests cover.
	@Test(arguments: Fixture.suites)
	func roundTripAllSuites(suite: MLS.CipherSuite) throws {
		Issue.record("pending")
	}

	// MARK: Restore, then keep working

	/// A restored receiver and the original it was archived from process
	/// the same commit and end with equal snapshots, so no state that
	/// processing reads is missing from the archive.
	@Test func restoredAndOriginalAgreeAfterCommit() throws {
		Issue.record("pending")
	}

	/// A restored member commits, and its peer processes the commit.
	@Test func restoredCommitterCommitsAndPeerProcesses() throws {
		Issue.record("pending")
	}

	/// A restored member's pending Update by reference lands when a peer
	/// commits it.
	@Test func restoredPendingUpdateLandsByReference() throws {
		Issue.record("pending")
	}

	/// A restored receiver opens an application message sent after the
	/// archive was taken.
	@Test func restoredReceiverOpensApplicationMessage() throws {
		Issue.record("pending")
	}

	// MARK: Rejection

	/// An RFC 9420 archive is an unsupported format to Slim restore.
	@Test func rfcFormatRejected() throws {
		Issue.record("pending")
	}

	/// A provider for another cipher suite is rejected.
	@Test func cipherSuiteMismatchRejected() throws {
		Issue.record("pending")
	}

	/// An archive missing a credential, signature key or signature the tree
	/// references is an inconsistent store.
	@Test func missingObjectRejected() throws {
		Issue.record("pending")
	}

	/// An archive carrying an object the tree does not reference is an
	/// inconsistent store.
	@Test func unreferencedObjectRejected() throws {
		Issue.record("pending")
	}

	/// Objects duplicated, out of order or of a kind the tree never
	/// references (an HPKE ciphertext) are an inconsistent store.
	@Test func nonCanonicalObjectsRejected() throws {
		Issue.record("pending")
	}

	/// A malformed objects section is reported after the core section's
	/// config, suite and length checks, keeping the format-2 restore order.
	@Test func restoreFailureOrderKept() throws {
		Issue.record("pending")
	}

	/// A tree with a node of the wrong kind for its position is rejected.
	@Test func wrongNodeKindRejected() throws {
		Issue.record("pending")
	}

	/// A leaf index naming a blank or absent leaf is rejected.
	@Test func blankLeafIndexRejected() throws {
		Issue.record("pending")
	}

	/// A secret key off the member's direct path is rejected.
	@Test func offPathSecretKeyRejected() throws {
		Issue.record("pending")
	}
}
