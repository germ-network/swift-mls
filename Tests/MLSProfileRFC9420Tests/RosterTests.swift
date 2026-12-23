import Foundation
import MLSCodec
import MLSCrypto
import MLSGroupEngine
import MLSTreeKEM
import MLSVocabulary
import Testing

@testable import MLSProfileRFC9420

/// RFC 9420's engine roster matches decoded tree records
/// across every group lifecycle step.
@Suite("RFC 9420 roster parity")
struct RosterTests {
	private static let provider = SwiftCryptoProvider()
		.cipherSuiteProvider(for: .curve25519Aes128)!

	private func assertRosterParity(_ group: MLS.RFC9420.Group) throws {
		let memberViews = group.core.state.memberViews
		let nonBlank = group.tree.nonBlankLeaves()
		#expect(Set(memberViews.keys) == Set(nonBlank.map(\.index)))
		for (index, record) in nonBlank {
			let decoded = try MLS.RFC9420.LeafNode(mlsEncoded: record.encoded)
				.engineView
			#expect(memberViews[index] == decoded)
		}
	}

	@Test(
		"RFC roster equals decoded records across create, add, update, remove, path, join, and restore"
	)
	func rfcRosterEqualsDecodedRecordsAcrossLifecycle() throws {
		let suite = Self.provider

		// 1. Create
		let aliceMember = try SelfInteropTests.member("alice")
		var alice = try SelfInteropTests.createGroup(aliceMember)
		try assertRosterParity(alice)

		// 2. Add Bob + Join
		let bobMember = try SelfInteropTests.member("bob")
		let addBob = try alice.commit(
			suite, proposals: [.proposal(.add(bobMember.keyPackage))],
			signingKey: aliceMember.signingKey, randomness: .generate(suite))
		alice = addBob.group
		try assertRosterParity(alice)

		var bob = try MLS.RFC9420.Group.join(
			suite, welcome: try #require(addBob.welcome),
			credentials: bobMember.joinCredentials, psk: { _ in nil })
		try assertRosterParity(bob)

		// 3. Update (Bob proposes Update, Alice commits with Add Charlie + path)
		let proposed = try bob.proposeUpdate(
			suite, signingKey: bobMember.signingKey)
		let (proposalMessage, bobRef) = (proposed.message, proposed.ref)
		guard case .privateMessage(let framedProposal) = proposalMessage else {
			Issue.record("expected privateMessage")
			return
		}
		let opened = try alice.unprotect(suite, message: framedProposal)
		guard case .proposal(let framedContent) = opened.content else {
			Issue.record("expected proposal")
			return
		}
		var store = MLS.RFC9420.ProposalStore()
		_ = try store.insert(framedContent, suite)
		var bobStore = MLS.RFC9420.ProposalStore()
		_ = try bobStore.insert(proposed.verified, suite)

		let charlieMember = try SelfInteropTests.member("charlie")
		let commitUpdateAndAdd = try alice.commit(
			suite,
			proposals: [.reference(bobRef), .proposal(.add(charlieMember.keyPackage))],
			proposalStore: store,
			signingKey: aliceMember.signingKey, randomness: .generate(suite))
		alice = commitUpdateAndAdd.group
		try assertRosterParity(alice)

		try SelfInteropTests.processPrivate(
			&bob, suite, commitUpdateAndAdd.commit, proposals: bobStore)
		try assertRosterParity(bob)

		// 4. Remove Charlie + Path
		let removeCharlie = try alice.commit(
			suite, proposals: [.proposal(.remove(MLS.LeafIndex(value: 2)))],
			signingKey: aliceMember.signingKey, randomness: .generate(suite))
		alice = removeCharlie.group
		try assertRosterParity(alice)

		try SelfInteropTests.processPrivate(&bob, suite, removeCharlie.commit)
		try assertRosterParity(bob)

		// 5. Path-only commit
		let pathOnly = try bob.commit(
			suite, proposals: [], signingKey: bobMember.signingKey,
			randomness: .generate(suite))
		bob = pathOnly.group
		try assertRosterParity(bob)
		try SelfInteropTests.processPrivate(&alice, suite, pathOnly.commit)
		try assertRosterParity(alice)

		// 6. Snapshot restore
		let snapshot = try alice.makeSnapshot()
		let restored = try MLS.RFC9420.Group.restore(from: snapshot, suite)
		try assertRosterParity(restored)
	}
}
