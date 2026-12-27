import Foundation
import MLSCodec
import MLSCrypto
import MLSVocabulary
import SecretBytes
import Testing

@testable import MLSProfileSlim

/// Joining from a SlimWelcome (-01 §8; RFC 9420 §12.4.3.1).
@Suite struct WelcomeJoinTests {
	typealias Slim = MLS.Slim

	static let presentations: [Slim.WelcomePresentation] = [
		.encrypted, .plaintext(.keyPackageRef), .plaintext(.leafNodeIndex),
		.omitted(.keyPackageRef), .omitted(.leafNodeIndex),
	]

	/// alice's commit adding bob to a new group.
	private func added(
		_ suite: MLS.CipherSuite = .init(id: 0x0001),
		_ presentation: Slim.WelcomePresentation = .encrypted,
		proposals: [Slim.ProposalOrRef] = [],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil }
	) throws -> (alice: Fixture.Member, bob: Fixture.Member, sent: Fixture.Sent) {
		let alice = try Fixture.member(suite)
		let bob = try Fixture.member(suite, identity: "bob")
		let sent = try Fixture.commit(
			try alice.create(), alice, proposals: [Fixture.add(bob)] + proposals,
			carrier: bob.carrier, presentation: presentation, psk: psk)
		return (alice, bob, sent)
	}

	/// A message each way proves both sides derived the same epoch secrets.
	private func exchange(
		_ alice: Fixture.Member, _ a: Slim.Group, _ bob: Fixture.Member, _ b: Slim.Group
	) throws {
		#expect(a.context == b.context)
		var sender = a
		var receiver = b
		let hello = try sender.protect(
			alice.provider, applicationData: Data("hello".utf8), sign: alice.sign)
		#expect(
			try receiver.unprotect(bob.provider, message: hello).applicationData
				== Data("hello".utf8))
		let reply = try receiver.protect(
			bob.provider, applicationData: Data("hi".utf8), sign: bob.sign)
		#expect(
			try sender.unprotect(alice.provider, message: reply).applicationData
				== Data("hi".utf8))
	}

	@Test(
		"a member joins from each Welcome presentation and exchanges application messages",
		arguments: Fixture.suites)
	func joinFromEachMode(suite: MLS.CipherSuite) throws {
		for presentation in Self.presentations {
			let (alice, bob, sent) = try added(suite, presentation)
			let joined = try Fixture.joinWelcome(bob, sent)
			#expect(joined.myLeafIndex == MLS.LeafIndex(value: 1))
			try exchange(alice, sent.after, bob, joined)
		}
	}

	@Test("a Welcome sent without group_info joins once the DS populates it")
	func joinAfterDSPopulatesGroupInfo() throws {
		let (alice, bob, sent) = try added(.init(id: 0x0001), .omitted(.leafNodeIndex))
		#expect(try #require(sent.sentWelcome).message.groupInfo == nil)
		let populated = try Fixture.delivered(sent)
		guard case .plaintext(let info) = populated.groupInfo else {
			throw Fixture.Failure("the DS did not populate group_info")
		}
		#expect(info == sent.sentWelcome?.groupInfo)
		try exchange(alice, sent.after, bob, try Fixture.joinWelcome(bob, sent))
	}

	@Test("a Welcome without group_info is invalid")
	func absentGroupInfoRejected() throws {
		let (_, bob, sent) = try added(.init(id: 0x0001), .omitted(.leafNodeIndex))
		let bare = try #require(sent.sentWelcome).message
		#expect(throws: Slim.WireRuleError.groupInfoAbsent) {
			try Fixture.joinWelcome(bob, sent, welcome: bare)
		}
	}

	@Test(
		"a carrier missing the GroupInfo signature and tree objects throws one UnresolvedReferences naming all of them, and a retry joins"
	)
	func holdAndRetry() throws {
		let (alice, bob, sent) = try added(.init(id: 0x0001), .plaintext(.keyPackageRef))
		let welcome = try Fixture.delivered(sent)
		guard case .plaintext(let info) = welcome.groupInfo,
			case .signatureRef(let signatureRef) = info.signature
		else { throw Fixture.Failure("expected a clear GroupInfo") }

		var expected: Set<Slim.ReferenceID> = [Slim.ReferenceID(signatureRef)]
		for case .leaf(let leaf)? in sent.welcome.tree {
			expected.insert(Slim.ReferenceID(leaf.signatureKeyRef))
			expected.insert(Slim.ReferenceID(leaf.credentialRef))
			expected.insert(Slim.ReferenceID(leaf.signatureRef))
		}
		#expect(throws: Slim.UnresolvedReferences(missing: expected)) {
			try Fixture.joinWelcome(
				bob, sent, welcome: welcome, carrier: Slim.LargeObjectCarrier())
		}
		try exchange(alice, sent.after, bob, try Fixture.joinWelcome(bob, sent))
	}

	@Test(
		"a basic-processing join with no HPKE public keys succeeds, and late keys enable a path commit"
	)
	func basicProcessingJoin() throws {
		let (alice, bob, sent) = try added()
		var carrier = try Fixture.deliveredCarrier(sent)
		carrier.hpkePublicKeys = []
		let joined = try Fixture.joinWelcome(bob, sent, carrier: carrier)
		#expect(joined.context == sent.after.context)
		#expect(!joined.unresolvedEncryptionKeys.isEmpty)
		#expect(throws: Slim.UnresolvedReferences(missing: joined.unresolvedEncryptionKeys))
		{
			try Fixture.commit(joined, bob)
		}

		var supplied = joined
		try supplied.supply(try Fixture.deliveredCarrier(sent), using: bob.provider)
		#expect(supplied.unresolvedEncryptionKeys.isEmpty)
		let reply = try Fixture.commit(supplied, bob)
		#expect(
			try Fixture.receive(sent.after, alice, reply).applied.context
				== reply.after.context)
	}

	@Test(
		"the post-join check sees the joined context and tree, and a throwing check rejects the join"
	)
	func postJoinCheckHook() throws {
		struct Rejected: Error {}
		let (_, bob, sent) = try added()
		let seen = Locked<[UInt64]>([])
		func join(throwing: Bool) throws -> Slim.Group {
			try Slim.Group.joining(
				bob.provider, welcome: try Fixture.delivered(sent),
				carrier: try Fixture.deliveredCarrier(sent),
				keyPackage: bob.keyPackage,
				initSecretKey: bob.initSecretKey, leafSecretKey: bob.leafSecretKey,
				psk: { _ in nil }, recipientDecryptor: nil,
				leafAuthentication: .standard,
				classifier: .opaque,
				postJoinCheck: { context, tree in
					seen.withLock {
						$0 += [context.epoch, UInt64(tree.leafCount.value)]
					}
					if throwing { throw Rejected() }
				}, postCommitCheck: nil)
		}
		_ = try join(throwing: false)
		#expect(seen.withLock { $0 } == [1, 2])
		#expect(throws: Rejected.self) { try join(throwing: true) }
	}

	@Test("a package recipient decryptor replaces the default")
	func customRecipientDecryptor() throws {
		let (_, bob, sent) = try added()
		let welcome = try Fixture.delivered(sent)
		let calls = Locked<[(Data, MLS.LeafIndex?)]>([])
		func join(
			_ decryptor: @escaping Slim.Group.RecipientDecryptor
		) throws -> Slim.Group {
			try Slim.Group.joining(
				bob.provider, welcome: welcome,
				carrier: try Fixture.deliveredCarrier(sent),
				keyPackage: bob.keyPackage, initSecretKey: bob.initSecretKey,
				leafSecretKey: bob.leafSecretKey, psk: { _ in nil },
				recipientDecryptor: decryptor, leafAuthentication: .standard,
				classifier: .opaque, postJoinCheck: nil, postCommitCheck: nil)
		}
		#expect(throws: MLS.GroupError.noMatchingWelcomeSecret) {
			try join { _, _, _ in nil }
		}
		let joined = try join { entry, context, ownLeaf in
			calls.withLock { $0.append((context, ownLeaf)) }
			return try MLS.decryptWithLabel(
				bob.provider, privateKey: bob.initSecretKey, label: "Welcome",
				context: context, enc: entry.encryptedGroupSecrets.kemOutput,
				ciphertext: entry.encryptedGroupSecrets.ciphertext)
		}
		#expect(joined.context == sent.after.context)
		let recorded = calls.withLock { $0 }
		#expect(recorded.count == 1)
		#expect(recorded[0].0 == (try Fixture.entryContext(of: welcome, info: nil)))
		#expect(recorded[0].1 == nil)
	}

	@Test("an external PSK in GroupSecrets is resolved through psk")
	func externalPSKJoin() throws {
		let provider = try Fixture.provider(.init(id: 0x0001))
		let identifier = MLS.PreSharedKeyIdentifier.external(
			pskID: Data("psk".utf8), nonce: Data(repeating: 7, count: provider.hashSize)
		)
		let secret = try SecretBytes(bytes: Data(repeating: 9, count: provider.hashSize))
		let (alice, bob, sent) = try added(
			proposals: [.proposal(.preSharedKey(identifier))], psk: { _ in secret })
		let requested = Locked<[MLS.PreSharedKeyIdentifier]>([])
		let joined = try Fixture.joinWelcome(
			bob, sent,
			psk: { id in
				requested.withLock { $0.append(id) }
				return secret
			})
		#expect(requested.withLock { $0 } == [identifier])
		try exchange(alice, sent.after, bob, joined)
		let wrong = try SecretBytes(bytes: Data(repeating: 1, count: provider.hashSize))
		#expect(throws: MLS.CryptoError.self) {
			try Fixture.joinWelcome(bob, sent, psk: { _ in wrong })
		}
	}

	@Test("a lone application-usage resumption PSK is resolved through psk")
	func applicationResumptionPSKJoin() throws {
		let suite = MLS.CipherSuite(id: 0x0001)
		let alice = try Fixture.member(suite)
		let bob = try Fixture.member(suite, identity: "bob")
		let group = try alice.create()
		let identifier = MLS.PreSharedKeyIdentifier.resumption(
			.init(usage: .application, groupID: group.context.groupID, epoch: 0),
			nonce: Data(repeating: 5, count: alice.provider.hashSize))
		let secret = try #require(group.core.resumptionPsks[0])
		let sent = try Fixture.commit(
			group, alice,
			proposals: [Fixture.add(bob), .proposal(.preSharedKey(identifier))],
			carrier: bob.carrier)
		let requested = Locked<[MLS.PreSharedKeyIdentifier]>([])
		let joined = try Fixture.joinWelcome(
			bob, sent,
			psk: { id in
				requested.withLock { $0.append(id) }
				return secret
			})
		#expect(requested.withLock { $0 } == [identifier])
		try exchange(alice, sent.after, bob, joined)
	}
}
