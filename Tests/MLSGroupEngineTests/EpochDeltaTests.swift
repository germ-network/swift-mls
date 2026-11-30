import Foundation
import MLSCodec
import MLSGroupEngine
import MLSVocabulary
import Testing

/// Applying an epoch delta over a profile that is not RFC 9420.
@Suite struct EpochDeltaTests {
	private typealias Projection = SyntheticProjection
	/// A delta applies only onto the context it was validated against.
	@Test(.disabled("pending"))
	func applyRejectsStaleBase() throws {
		Issue.record("pending")
	}

	/// A delta applies only onto exactly its base membership leaves.
	@Test(.disabled("pending"))
	func applyRejectsMembershipMismatch() throws {
		Issue.record("pending")
	}

	/// Two memberships on one leaf never match the base leaf set.
	@Test(.disabled("pending"))
	func applyRejectsDuplicateLeafMemberships() throws {
		Issue.record("pending")
	}

	/// A full eviction returns the core and memberships unchanged.
	@Test(.disabled("pending"))
	func applyLeavesStateUnchangedOnFullEviction() throws {
		Issue.record("pending")
	}

	/// The memberships the commit removes are dropped; the rest survive.
	@Test(.disabled("pending"))
	func applyDropsRemovedMemberships() throws {
		Issue.record("pending")
	}

	/// Each surviving membership gets exactly its new secret keys.
	@Test(.disabled("pending"))
	func applyInstallsSurvivorKeys() throws {
		Issue.record("pending")
	}

	/// A surviving membership without new keys is an error.
	@Test(.disabled("pending"))
	func applyThrowsWhenASurvivorHasNoKeys() throws {
		Issue.record("pending")
	}

	/// The advance clears every survivor's pending updates.
	@Test(.disabled("pending"))
	func applyRetiresPendingUpdates() throws {
		Issue.record("pending")
	}

	/// Own-send state resets to the new epoch, dropping a seeded ratchet chain.
	@Test(.disabled("pending"))
	func applyResetsOwnSendToNewEpoch() throws {
		Issue.record("pending")
	}

	/// The advance installs the new context, tree, epoch secrets and transcript hash.
	@Test(.disabled("pending"))
	func applyInstallsNewContextTreeEpochAndTranscript() throws {
		Issue.record("pending")
	}

	/// Retained past-epoch stores come from the core, not the delta.
	@Test(.disabled("pending"))
	func applyKeepsRetainedStoresFromCore() throws {
		Issue.record("pending")
	}

	/// Message secrets are pruned against the new epoch.
	@Test(.disabled("pending"))
	func applyPrunesMessageSecretsAgainstNewEpoch() throws {
		Issue.record("pending")
	}

	/// The new resumption PSK is added and PSKs are pruned against the new epoch.
	@Test(.disabled("pending"))
	func applyAddsResumptionPskAndPrunesAgainstNewEpoch() throws {
		Issue.record("pending")
	}

	/// Only the new epoch's exporter tree remains.
	@Test(.disabled("pending"))
	func applyReplacesExporterTree() throws {
		Issue.record("pending")
	}
}
