import Foundation
import MLSGroupEngine
import MLSKeySchedule
import MLSVocabulary
import SecretBytes
import Testing

/// The tree-independent snapshot sections (spec/snapshot.md §4.2-§4.6), made
/// and restored by the engine with no profile in scope. Each direction is
/// checked against literal values, so a slip made symmetrically on both sides
/// still fails.
@Suite struct SnapshotArchiveTests {
	@Test(
		"live, skipped-key and retired ratchet chains archive to the literal §4.3 Chain values",
		.disabled("pending: archive types not yet in the engine"))
	func chainArchivesToLiteral() throws {}

	@Test(
		"literal §4.3 Chain values restore to the live, skipped-key and retired ratchet chains",
		.disabled("pending: archive types not yet in the engine"))
	func chainRestoresFromLiteral() throws {}

	@Test(
		"a message-secret store archives to its literal §4.3 store, packing chain keys as leaf << 1 | kind",
		.disabled("pending: archive types not yet in the engine"))
	func storeArchivesToLiteral() throws {}

	@Test(
		"a store whose chain names a leaf at or beyond leaf_count is rejected",
		.disabled("pending: archive types not yet in the engine"))
	func storeRejectsOutOfRangeChainLeaf() throws {}

	@Test(
		"epoch secrets and retention archive to their literal §4.2 and §4.4 values, field by field",
		.disabled("pending: archive types not yet in the engine"))
	func epochSecretsAndRetentionArchiveToLiteral() throws {}

	@Test(
		"seeded own send state archives to its literal chains, and unseeded or stale state to none",
		.disabled("pending: archive types not yet in the engine"))
	func ownSendArchivesToLiteral() throws {}

	@Test(
		"a pending update set archives to dense index-keyed entries, and restores with epoch and node 2 * leaf",
		.disabled("pending: archive types not yet in the engine"))
	func pendingUpdateArchivesDensely() throws {}

	@Test(
		"windowed maps keep exactly the epochs the retention policy retains, and restore rejects any outside it",
		.disabled("pending: archive types not yet in the engine"))
	func windowedMapsHonourRetention() throws {}
}
