import Foundation
import MLSCodec
import MLSCrypto
import MLSGroupEngine
import MLSTreeKEM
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

	// MARK: Helpers

	/// Counts the calls its check closure sees.
	private final class Calls: @unchecked Sendable {
		private let lock = NSLock()
		private var count = 0
		var value: Int {
			lock.lock()
			defer { lock.unlock() }
			return count
		}
		var check: Slim.Group.StateCheck {
			{ _, _ in
				self.lock.lock()
				self.count += 1
				self.lock.unlock()
			}
		}
	}

	private static let customType = MLS.ProposalType(rawValue: 0xF001)

	private static let customClassifier = Slim.CustomProposalClassifier { type, body in
		type == customType ? .add(try Slim.KeyPackage(mlsEncoded: body)) : nil
	}

	/// `group` archived and restored, checked equal to it in everything
	/// observable: the snapshot, member views, context, missing keys, held
	/// keys and signatures and the tree's objects.
	@discardableResult
	private func roundTrip(
		_ group: Slim.Group,
		classifier: Slim.CustomProposalClassifier = .opaque,
		postCommitCheck: Slim.Group.StateCheck? = nil
	) throws -> Slim.Group {
		let provider = try Fixture.provider(group.context.cipherSuite)
		let restored = try Slim.Group.restore(
			from: try group.archive(), provider, leafAuthentication: .standard,
			classifier: classifier, postCommitCheck: postCommitCheck)
		try expectEqual(restored, group)
		try expectCanonicalObjects(group)
		return restored
	}

	/// The archived objects are strictly increasing by encoding in each list
	/// (so sorted and duplicate-free) and hold no HPKE ciphertexts.
	private func expectCanonicalObjects(_ group: Slim.Group) throws {
		let objects = try Slim.LargeObjectCarrier(
			mlsEncoded: try group.makeSnapshot().objects)
		func increasing<Object: MLSCodable>(_ list: [Object]) throws -> Bool {
			let encodings = try list.map { try $0.mlsEncoded() }
			return zip(encodings, encodings.dropFirst()).allSatisfy {
				$0.lexicographicallyPrecedes($1)
			}
		}
		#expect(try increasing(objects.hpkePublicKeys))
		#expect(try increasing(objects.signaturePublicKeys))
		#expect(try increasing(objects.credentials))
		#expect(try increasing(objects.signatures))
		#expect(objects.hpkeCiphertexts.isEmpty)
	}

	private func expectEqual(_ restored: Slim.Group, _ original: Slim.Group) throws {
		#expect(try restored.makeSnapshot() == original.makeSnapshot())
		#expect(restored.core.memberViews == original.core.memberViews)
		#expect(restored.context == original.context)
		#expect(restored.myLeafIndex == original.myLeafIndex)
		#expect(restored.unresolvedEncryptionKeys == original.unresolvedEncryptionKeys)
		#expect(restored.keys == original.keys)
		#expect(restored.signatures == original.signatures)
		#expect(try restored.canonicalTreeObjects() == original.canonicalTreeObjects())
	}

	private func customMembers(_ names: String...) throws -> [Fixture.Member] {
		try names.map {
			try Fixture.member(
				identity: $0,
				capabilities: Fixture.capabilities(
					.init(id: 0x0001),
					extensions: [
						Fixture.appDataDictionaryType,
						Slim.Draft01.ExtensionType.slimMLS,
					], proposals: [Self.customType]))
		}
	}

	private func customAdd(_ member: Fixture.Member) throws -> Slim.ProposalOrRef {
		.proposal(
			.custom(type: Self.customType, body: try member.keyPackage.mlsEncoded()))
	}

	/// bob's Update by reference, proposed to alice and committed by her.
	private struct Updating {
		let alice: Fixture.Member
		let bob: Fixture.Member
		let bobProposing: Slim.Group
		let proposed: Slim.SentProposal
		let commit: Fixture.Sent
	}

	private func updating() throws -> Updating {
		let (alice, bob, a, b) = try Fixture.pair()
		let keys = try bob.provider.hpkeGenerateKeyPair()
		let transition = try b.proposingUpdate(
			bob.provider, encryptionKey: keys, sign: bob.sign, framing: .clear)
		let proposed = transition.output
		var aliceReceiving = a
		guard
			case .verified(let seen) = try aliceReceiving.verify(
				alice.provider, proposal: proposed.message,
				carrier: proposed.carrier
			)
		else { throw Fixture.Failure("proposal not verified") }
		let commit = try Fixture.commit(
			a, alice, proposals: [.reference(seen.ref)], verifiedProposals: [seen])
		return Updating(
			alice: alice, bob: bob, bobProposing: transition.group, proposed: proposed,
			commit: commit)
	}

	/// alice and carol after alice removed bob from a three-member group:
	/// leaf 1 is blank.
	private func afterRemove() throws -> (alice: Slim.Group, carol: Slim.Group) {
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(identity: "carol")
		let adding = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier)
		_ = try Fixture.receive(b, bob, adding).applied
		let carolAt2 = try Fixture.join(carol, adding, at: 2)
		let removing = try Fixture.commit(
			adding.after, alice,
			proposals: [.proposal(.remove(MLS.LeafIndex(value: 1)))],
			framing: .encrypted)
		return (
			removing.after,
			try Fixture.receive(carolAt2, carol, removing).applied
		)
	}

	/// bob's group after alice's path commit (a parent node holds a key),
	/// with its provider.
	private func receiver() throws -> (
		provider: any MLS.CipherSuiteProvider, group: Slim.Group
	) {
		let (alice, bob, a, b) = try Fixture.pair()
		return (
			bob.provider,
			try Fixture.receive(b, bob, try Fixture.commit(a, alice)).applied
		)
	}

	private func restoring(
		_ snapshot: Slim.Group.Snapshot, _ provider: any MLS.CipherSuiteProvider
	) throws -> Slim.Group {
		try Slim.Group.restore(from: try SecretArchive(encoding: snapshot), provider)
	}

	private func objects(of snapshot: Slim.Group.Snapshot) throws -> Slim.LargeObjectCarrier {
		try Slim.LargeObjectCarrier(mlsEncoded: snapshot.objects)
	}

	/// `carrier`, deduplicated and sorted: the canonical form an archive holds.
	private func canonicalized(_ carrier: Slim.LargeObjectCarrier) throws
		-> Slim.LargeObjectCarrier
	{
		func canonical<Object: MLSCodable>(_ list: [Object]) throws -> [Object] {
			var seen: [Data: Object] = [:]
			for object in list { seen[try object.mlsEncoded()] = object }
			return seen.sorted { $0.key.lexicographicallyPrecedes($1.key) }.map(\.value)
		}
		return Slim.LargeObjectCarrier(
			hpkePublicKeys: try canonical(carrier.hpkePublicKeys),
			signaturePublicKeys: try canonical(carrier.signaturePublicKeys),
			credentials: try canonical(carrier.credentials),
			signatures: try canonical(carrier.signatures))
	}

	/// A top-level map of format 2's shape (a `memberships` map at key 2),
	/// built from engine types.
	private struct FormatTwo: Codable {
		var format: UInt64
		var core: MLS.GroupEngine.CoreArchive
		var memberships: MLS.GroupEngine.IntegerKeyedMap<MLS.GroupEngine.MembershipArchive>

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case format = 0
			case core = 1
			case memberships = 2
		}
	}

	// MARK: Round trip at each lifecycle point

	/// A freshly created one-member group round-trips.
	@Test func roundTripAfterCreate() throws {
		let alice = try Fixture.member()
		try roundTrip(try alice.create())
	}

	/// Both sides of an Add by KeyPackage round-trip.
	@Test func roundTripAfterAdd() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		try roundTrip(a)
		try roundTrip(b)

		// A member who shares alice's credential adds no second copy of it.
		let twin = try Fixture.member()
		let adding = try Fixture.commit(
			a, alice, proposals: [Fixture.add(twin)], carrier: twin.carrier)
		#expect(
			twin.keyPackage.leafNode.credentialRef
				== alice.keyPackage.leafNode.credentialRef)
		let archived = try Slim.LargeObjectCarrier(
			mlsEncoded: try adding.after.makeSnapshot().objects)
		#expect(adding.after.treeObjects().credentials.count == 3)
		#expect(archived.credentials.count == 2)
		try roundTrip(adding.after)
		try roundTrip(try Fixture.receive(b, bob, adding).applied)
	}

	/// A three-member group round-trips after a Remove leaves a blank leaf.
	@Test func roundTripThreeMemberAfterRemove() throws {
		let (removing, carolAt3) = try afterRemove()
		#expect(removing.roster.map(\.leaf.value) == [0, 2])
		try roundTrip(removing)
		let restored = try roundTrip(carolAt3)
		#expect(restored.roster.map(\.leaf.value) == [0, 2])
	}

	/// A group round-trips after a commit with an external PSK.
	@Test func roundTripAfterExternalPsk() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let identifier = MLS.PreSharedKeyIdentifier.external(
			pskID: Data("psk".utf8),
			nonce: Data(repeating: 7, count: alice.provider.hashSize))
		let secret = try SecretBytes(
			bytes: Data(repeating: 9, count: alice.provider.hashSize))
		let sent = try Fixture.commit(
			a, alice, proposals: [.proposal(.preSharedKey(identifier))], path: false,
			psk: { _ in secret })
		let bobAt2 = try Fixture.receive(
			b, bob, sent.message, carrier: sent.carrier, psk: { _ in secret }
		).applied
		try roundTrip(sent.after)
		try roundTrip(bobAt2)
	}

	/// A group round-trips after a commit with a resumption PSK, keeping the
	/// retained resumption secrets.
	@Test func roundTripAfterResumptionPsk() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let first = try Fixture.commit(a, alice)
		let bobAt2 = try Fixture.receive(b, bob, first).applied
		let identifier = MLS.PreSharedKeyIdentifier.resumption(
			.init(
				usage: .application, groupID: a.context.groupID,
				epoch: first.after.epoch),
			nonce: Data(repeating: 3, count: alice.provider.hashSize))
		let second = try Fixture.commit(
			first.after, alice, proposals: [.proposal(.preSharedKey(identifier))],
			path: false)
		let bobAt3 = try Fixture.receive(bobAt2, bob, second).applied
		#expect(try second.after.makeSnapshot().core.resumptionPsks.entries.count > 1)
		try roundTrip(second.after)
		try roundTrip(bobAt3)
	}

	/// A group round-trips after a commit that rotates the committer's
	/// signature key, keeping the new key and credential in the roster.
	@Test func roundTripAfterSignatureRotation() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let rotated = try Fixture.Signer(alice.signer.suite, identity: "alice-2")
		let provider = alice.provider
		let sign: MLS.SigningClosure = { request in
			try provider.sign(
				privateKey: request.role == .framedContent
					? alice.signer.secretKey : rotated.secretKey,
				content: request.signContent)
		}
		let rotating = try Fixture.commit(
			a, alice,
			newIdentity: MLS.NewSigningIdentity(
				credential: rotated.credential, signatureKey: rotated.publicKey),
			sign: sign)
		let bobAt2 = try Fixture.receive(b, bob, rotating).applied
		for group in [try roundTrip(rotating.after), try roundTrip(bobAt2)] {
			#expect(group.roster.first?.presentation.credential == rotated.credential)
		}
	}

	/// A receiver with HPKE keys trimmed from its carrier stays exactly as
	/// unresolved after restore, and round-trips again after a late supply.
	@Test func roundTripTrimmedReceiverBeforeAndAfterSupply() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice)
		var trimmed = sent.carrier
		trimmed.hpkePublicKeys = []
		let bobAt2 = try Fixture.receive(b, bob, sent, carrier: trimmed).applied
		#expect(!bobAt2.unresolvedEncryptionKeys.isEmpty)
		var restored = try roundTrip(bobAt2)
		try restored.supply(sent.carrier, using: bob.provider)
		#expect(restored.unresolvedEncryptionKeys.isEmpty)
		try roundTrip(restored)
	}

	/// A member with two outstanding Updates by reference round-trips with
	/// both pending key pairs.
	@Test func roundTripWithPendingUpdate() throws {
		let (_, bob, _, b) = try Fixture.pair()
		let first = try b.proposingUpdate(
			bob.provider, encryptionKey: try bob.provider.hpkeGenerateKeyPair(),
			sign: bob.sign, framing: .clear)
		let second = try first.group.proposingUpdate(
			bob.provider, encryptionKey: try bob.provider.hpkeGenerateKeyPair(),
			sign: bob.sign, framing: .clear)
		#expect(second.group.membership.pendingUpdate?.updates.count == 2)
		let restored = try roundTrip(second.group)
		#expect(restored.membership.pendingUpdate?.updates.count == 2)
	}

	/// A group whose custom proposal its classifier reads as an Add
	/// round-trips, and the restored receiver, given the same classifier and
	/// post-commit check, runs both on the next commit.
	@Test func roundTripAfterCustomAdd() throws {
		let members = try customMembers("alice", "bob", "carol")
		let (alice, bob, carol) = (members[0], members[1], members[2])
		let classifier = Self.customClassifier
		let calls = Calls()
		let first = try Fixture.commit(
			try alice.create(classifier: classifier), alice,
			proposals: [try customAdd(bob)], carrier: bob.carrier, path: false)
		let bobAt1 = try Fixture.join(
			bob, first, at: 1, classifier: classifier, postCommitCheck: calls.check)
		try roundTrip(first.after, classifier: classifier)
		let restored = try roundTrip(
			bobAt1, classifier: classifier, postCommitCheck: calls.check)

		let second = try Fixture.commit(
			first.after, alice, proposals: [try customAdd(carol)],
			carrier: carol.carrier)
		let received = try Fixture.receive(restored, bob, second).applied
		#expect(received.roster.count == 3)
		#expect(received.context == second.after.context)
		#expect(calls.value == 1)
	}

	/// Own send ratchets, skipped keys and a retained prior epoch survive a
	/// round trip after application messages.
	@Test func roundTripAfterApplicationMessages() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		var sender = a
		var receiver = b
		let first = try sender.protect(
			alice.provider, applicationData: Data("one".utf8), sign: alice.sign)
		let second = try sender.protect(
			alice.provider, applicationData: Data("two".utf8), sign: alice.sign)
		// Opening the second message first leaves the first message's key skipped.
		try receiver.unprotect(bob.provider, message: second)

		var restoredSender = try roundTrip(sender)
		let third = try restoredSender.protect(
			alice.provider, applicationData: Data("three".utf8), sign: alice.sign)
		#expect(
			try receiver.unprotect(bob.provider, message: third).applicationData
				== Data("three".utf8))

		var restoredReceiver = try roundTrip(receiver)
		#expect(
			try restoredReceiver.unprotect(bob.provider, message: first).applicationData
				== Data("one".utf8))

		// A retained prior epoch survives: a message from epoch 1 opens after
		// the group has advanced and been restored.
		let late = try restoredSender.protect(
			alice.provider, applicationData: Data("late".utf8), sign: alice.sign)
		let advance = try Fixture.commit(restoredSender, alice)
		let bobAt2 = try Fixture.receive(receiver, bob, advance).applied
		var restoredAt2 = try roundTrip(bobAt2)
		#expect(
			try restoredAt2.unprotect(bob.provider, message: late).applicationData
				== Data("late".utf8))
	}

	/// The round trip holds for every hash length the tests cover.
	@Test(arguments: Fixture.suites)
	func roundTripAllSuites(suite: MLS.CipherSuite) throws {
		let (alice, bob, a, b) = try Fixture.pair(suite)
		let sent = try Fixture.commit(a, alice)
		let bobAt2 = try Fixture.receive(b, bob, sent).applied
		try roundTrip(sent.after)
		try roundTrip(bobAt2)

		var restored = try Slim.Group.restore(from: try bobAt2.archive(), bob.provider)
		let next = try Fixture.commit(sent.after, alice)
		restored = try Fixture.receive(restored, bob, next).applied
		#expect(restored.context == next.after.context)
	}

	// MARK: Restore, then keep working

	/// A restored receiver and the original it was archived from process
	/// the same commit and end with equal snapshots, so no state that
	/// processing reads is missing from the archive.
	@Test func restoredAndOriginalAgreeAfterCommit() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let restored = try roundTrip(b)
		let sent = try Fixture.commit(a, alice, framing: .encrypted)
		let fromOriginal = try Fixture.receive(b, bob, sent).applied
		let fromRestored = try Fixture.receive(restored, bob, sent).applied
		#expect(fromRestored.context == sent.after.context)
		try expectEqual(fromRestored, fromOriginal)
	}

	/// A restored member commits, and its peer processes the commit.
	@Test func restoredCommitterCommitsAndPeerProcesses() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let restored = try roundTrip(a)
		let sent = try Fixture.commit(restored, alice)
		let bobAt2 = try Fixture.receive(b, bob, sent).applied
		#expect(bobAt2.context == sent.after.context)
		let reply = try Fixture.commit(bobAt2, bob)
		#expect(
			try Fixture.receive(sent.after, alice, reply).applied.context
				== reply.after.context)
	}

	/// A restored member's pending Update by reference lands when a peer
	/// commits it.
	@Test func restoredPendingUpdateLandsByReference() throws {
		let scenario = try updating()
		let restored = try roundTrip(scenario.bobProposing)
		let commit = scenario.commit
		let received = try Fixture.receive(
			restored, scenario.bob, commit.message, carrier: commit.carrier,
			verifiedProposals: [scenario.proposed.verified]
		).applied
		#expect(received.context == commit.after.context)
		let original = try Fixture.receive(
			scenario.bobProposing, scenario.bob, commit.message,
			carrier: commit.carrier,
			verifiedProposals: [scenario.proposed.verified]
		).applied
		try expectEqual(received, original)
	}

	/// A restored receiver opens an application message sent after the
	/// archive was taken.
	@Test func restoredReceiverOpensApplicationMessage() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let restored = try roundTrip(b)
		var sender = a
		let message = try sender.protect(
			alice.provider, applicationData: Data("after".utf8), sign: alice.sign)
		let opened = try restored.unprotecting(bob.provider, message).output
		#expect(opened.applicationData == Data("after".utf8))
		#expect(opened.sender == MLS.LeafIndex(value: 0))
	}

	/// A restored group authenticates leaves with the policy restore was
	/// given, not the standard one.
	@Test func restoredGroupKeepsLeafAuthentication() throws {
		struct Marker: Error {}
		let (alice, bob, a, b) = try Fixture.pair()
		let rejecting = Slim.LeafAuthentication { _, _, _ in throw Marker() }
		let restored = try Slim.Group.restore(
			from: try b.archive(), bob.provider, leafAuthentication: rejecting,
			classifier: .opaque, postCommitCheck: nil)
		let sent = try Fixture.commit(a, alice)
		guard case .rejected(let error) = try Fixture.receive(restored, bob, sent).result
		else { throw Fixture.Failure("commit accepted") }
		#expect(error is Marker)
	}

	// MARK: Rejection

	/// An RFC 9420 archive is an unsupported format to Slim restore.
	@Test func rfcFormatRejected() throws {
		let (provider, group) = try receiver()
		let snapshot = try group.makeSnapshot()
		let archive = try SecretArchive(
			encoding: FormatTwo(
				format: 2, core: snapshot.core,
				memberships: MLS.GroupEngine.IntegerKeyedMap([
					UInt64(snapshot.leafIndex): snapshot.membership
				])))
		#expect(throws: MLS.SnapshotError.unsupportedFormat(2)) {
			try Slim.Group.restore(from: archive, provider)
		}
		var foreign = snapshot
		foreign.format = Slim.Group.snapshotFormat + 1
		#expect(throws: MLS.SnapshotError.unsupportedFormat(Slim.Group.snapshotFormat + 1))
		{
			try restoring(foreign, provider)
		}
	}

	/// A provider for another cipher suite is rejected.
	@Test func cipherSuiteMismatchRejected() throws {
		let (_, group) = try receiver()
		let other = try Fixture.provider(.init(id: 0x0007))
		#expect(throws: MLS.SnapshotError.cipherSuiteMismatch) {
			try restoring(try group.makeSnapshot(), other)
		}
	}

	/// An archive missing a credential, signature key or signature the tree
	/// references is an inconsistent store.
	@Test func missingObjectRejected() throws {
		let (provider, group) = try receiver()
		let snapshot = try group.makeSnapshot()
		var withoutCredential = try objects(of: snapshot)
		withoutCredential.credentials.removeFirst()
		var withoutKey = try objects(of: snapshot)
		withoutKey.signaturePublicKeys.removeFirst()
		var withoutSignature = try objects(of: snapshot)
		withoutSignature.signatures.removeFirst()
		for carrier in [withoutCredential, withoutKey, withoutSignature] {
			var damaged = snapshot
			damaged.objects = try carrier.mlsEncoded()
			#expect(throws: MLS.SnapshotError.inconsistentStore("objects")) {
				try restoring(damaged, provider)
			}
		}
		// A missing HPKE key is not an inconsistency: it restores as unresolved.
		var withoutHpke = try objects(of: snapshot)
		withoutHpke.hpkePublicKeys.removeFirst()
		var trimmed = snapshot
		trimmed.objects = try withoutHpke.mlsEncoded()
		let restored = try restoring(trimmed, provider)
		#expect(restored.keys.count == group.keys.count - 1)
	}

	/// An archive carrying an object the tree does not reference is an
	/// inconsistent store.
	@Test func unreferencedObjectRejected() throws {
		let (provider, group) = try receiver()
		let snapshot = try group.makeSnapshot()
		let stranger = try Fixture.member(identity: "mallory")
		let unreferenced: [Slim.LargeObjectCarrier] = [
			Slim.LargeObjectCarrier(hpkePublicKeys: stranger.carrier.hpkePublicKeys),
			Slim.LargeObjectCarrier(
				signaturePublicKeys: stranger.carrier.signaturePublicKeys),
			Slim.LargeObjectCarrier(credentials: stranger.carrier.credentials),
			Slim.LargeObjectCarrier(signatures: stranger.carrier.signatures),
		]
		for extra in unreferenced {
			var carrier = try objects(of: snapshot)
			carrier.hpkePublicKeys += extra.hpkePublicKeys
			carrier.signaturePublicKeys += extra.signaturePublicKeys
			carrier.credentials += extra.credentials
			carrier.signatures += extra.signatures
			var damaged = snapshot
			damaged.objects = try canonicalized(carrier).mlsEncoded()
			#expect(throws: MLS.SnapshotError.inconsistentStore("objects")) {
				try restoring(damaged, provider)
			}
		}
	}

	/// Objects duplicated, out of order or of a kind the tree never
	/// references (an HPKE ciphertext) are an inconsistent store.
	@Test func nonCanonicalObjectsRejected() throws {
		let (provider, group) = try receiver()
		let snapshot = try group.makeSnapshot()
		var duplicated = try objects(of: snapshot)
		duplicated.credentials.append(duplicated.credentials[0])
		var reversed = try objects(of: snapshot)
		reversed.signaturePublicKeys.reverse()
		var withCiphertext = try objects(of: snapshot)
		withCiphertext.hpkeCiphertexts = [
			MLS.HpkeCiphertext(kemOutput: Data([1]), ciphertext: Data([2]))
		]
		for carrier in [duplicated, reversed, withCiphertext] {
			#expect(try objects(of: snapshot) != carrier)
			var damaged = snapshot
			damaged.objects = try carrier.mlsEncoded()
			#expect(throws: MLS.SnapshotError.inconsistentStore("objects")) {
				try restoring(damaged, provider)
			}
		}
	}

	/// A malformed objects section is reported after the core section's
	/// config, suite and length checks, keeping the format-2 restore order.
	@Test func restoreFailureOrderKept() throws {
		let (provider, group) = try receiver()
		var malformed = try group.makeSnapshot()
		malformed.objects = Data([0xFF])
		// The objects section is read at the tree step, so it fails on its own...
		#expect(throws: MLS.SnapshotError.inconsistentStore("objects")) {
			try restoring(malformed, provider)
		}

		// ...but the core's config, suite and length checks come first.
		var configured = malformed
		configured.core.config = MLS.GroupEngine.SnapshotConfig()
		#expect(throws: MLS.SnapshotError.unexpectedConfig) {
			try restoring(configured, provider)
		}
		let other = try Fixture.provider(.init(id: 0x0007))
		#expect(throws: MLS.SnapshotError.cipherSuiteMismatch) {
			try restoring(malformed, other)
		}
		var shortHash = malformed
		shortHash.core.interimTranscriptHash = Data([1])
		#expect(
			throws: MLS.SnapshotError.wrongLength(
				field: "interim_transcript_hash", expected: provider.hashSize,
				actual: 1)
		) {
			try restoring(shortHash, provider)
		}
	}

	/// A tree with a node of the wrong kind for its position is rejected.
	@Test func wrongNodeKindRejected() throws {
		let (provider, group) = try receiver()
		let snapshot = try group.makeSnapshot()
		let nodes = try Slim.decodeRatchetTree(snapshot.core.ratchetTree)
		#expect(nodes.count == 3)

		var parentAtLeaf = snapshot
		var misplaced = nodes
		misplaced[0] = nodes[1]
		parentAtLeaf.core.ratchetTree = try Slim.encodeRatchetTree(misplaced)
		#expect(throws: MLS.TreeKEM.TreeError.wrongNodeKind(index: 0)) {
			try restoring(parentAtLeaf, provider)
		}

		var leafAtParent = snapshot
		misplaced = nodes
		misplaced[1] = nodes[0]
		leafAtParent.core.ratchetTree = try Slim.encodeRatchetTree(misplaced)
		#expect(throws: MLS.TreeKEM.TreeError.wrongNodeKind(index: 1)) {
			try restoring(leafAtParent, provider)
		}
	}

	/// A leaf index naming a blank or absent leaf is rejected.
	@Test func blankLeafIndexRejected() throws {
		let (_, carol) = try afterRemove()
		let provider = try Fixture.provider(carol.context.cipherSuite)
		var blank = try carol.makeSnapshot()
		blank.leafIndex = 1
		#expect(throws: MLS.SnapshotError.myLeafIndexBlank(1)) {
			try restoring(blank, provider)
		}
		var absent = blank
		absent.leafIndex = UInt32.max
		#expect(throws: MLS.SnapshotError.myLeafIndexBlank(UInt32.max)) {
			try restoring(absent, provider)
		}
	}

	/// A secret key off the member's direct path is rejected.
	@Test func offPathSecretKeyRejected() throws {
		let (provider, group) = try receiver()
		let snapshot = try group.makeSnapshot()
		let secret = try SecretField(
			wrappedValue: SecretBytes(
				bytes: Data(repeating: 1, count: provider.hpkeSecretKeySize ?? 32)))
		// bob is leaf 1 (node 2): node 0 is alice's leaf, off his direct path.
		var otherLeaf = snapshot
		otherLeaf.membership.treeSecretKeys.entries[0] = secret
		#expect(throws: MLS.SnapshotError.treeSecretKeyOffDirectPath(node: 0)) {
			try restoring(otherLeaf, provider)
		}
		// A node index past UInt32 names no node, even where its low 32 bits
		// are bob's own leaf.
		var beyond = snapshot
		beyond.membership.treeSecretKeys.entries[(1 << 32) | 2] = secret
		#expect(throws: MLS.SnapshotError.treeSecretKeyOffDirectPath(node: UInt32.max)) {
			try restoring(beyond, provider)
		}
		// A direct-path node that is blank holds no key.
		let (_, bob, _, b) = try Fixture.pair()
		var blankParent = try b.makeSnapshot()
		blankParent.membership.treeSecretKeys.entries[1] = secret
		#expect(throws: MLS.SnapshotError.treeSecretKeyOffDirectPath(node: 1)) {
			try restoring(blankParent, bob.provider)
		}
	}
}
