import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSGroupEngine
import MLSProfileSlim
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import Testing

/// The engine's proposal-list validation over MLS.Slim's projection, with real signed Slim
/// leaves and KeyPackages, case for case with the engine's synthetic suite.
@Suite struct SlimProposalValidationTests {
	typealias Slim = MLS.Slim
	typealias Projection = Slim.EngineProjection
	typealias Entry = (Slim.ResolvedProposal, MLS.Sender)
	typealias Tree = MLS.TreeKEM.RatchetTree<Slim.HPKEPublicKeyRef>
	typealias View = MLS.GroupEngine.LeafView<Slim.HPKEPublicKeyRef>

	static let suite = MLS.CipherSuite(id: 0x0001)
	static let groupID = Data("group".utf8)
	static let customType = MLS.ProposalType(rawValue: 0xF0A1)
	static let x509 = MLS.CredentialType(.x509)
	static let basic = MLS.CredentialType(.basic)
	static let identity = MLS.Credential.basic(identity: Data("id".utf8))

	private let world = World()

	/// Real keys by name, so a leaf "b" always has the same HPKE and signature
	/// keys and "b2" has others.
	private final class World: @unchecked Sendable {
		private var hpke: [String: MLS.HpkePublicKey] = [:]
		private var signers: [String: Fixture.Signer] = [:]
		let provider: any MLS.CipherSuiteProvider

		init() {
			provider = try! Fixture.provider(SlimProposalValidationTests.suite)
		}

		func key(_ tag: String) throws -> MLS.HpkePublicKey {
			if let key = hpke[tag] { return key }
			let key = try provider.hpkeGenerateKeyPair().1
			hpke[tag] = key
			return key
		}

		func signer(_ tag: String, credential: MLS.Credential) throws -> Fixture.Signer {
			if let signer = signers[tag] { return signer.with(credential: credential) }
			let signer = try Fixture.Signer(SlimProposalValidationTests.suite)
			signers[tag] = signer
			return signer.with(credential: credential)
		}

		func capabilities(
			proposals: [MLS.ProposalType], extensions: [MLS.ExtensionType],
			credentials: [MLS.CredentialType]
		) -> MLS.Capabilities {
			Fixture.capabilities(
				SlimProposalValidationTests.suite,
				extensions: [Fixture.appDataDictionaryType] + extensions,
				proposals: proposals, credentials: credentials)
		}
	}

	// MARK: Builders

	private func keyPackage(
		_ tag: String, sigKey: String? = nil, credential: MLS.Credential = identity,
		proposals: [MLS.ProposalType] = [], extensions: [MLS.ExtensionType] = [],
		credentials: [MLS.CredentialType] = [basic],
		lifetime: MLS.Lifetime = MLS.Lifetime(notBefore: 0, notAfter: .max),
		forged: Bool = false
	) throws -> Slim.ResolvedKeyPackage {
		let signer = try world.signer(sigKey ?? "sig-\(tag)", credential: credential)
		let entry = Fixture.BatchEntry(
			initKey: try signer.hpkePublicKey(), encryptionKey: try world.key(tag),
			lifetime: lifetime,
			capabilities: world.capabilities(
				proposals: proposals, extensions: extensions,
				credentials: credentials))
		let batch = try Fixture.handBatch(
			signer, entries: [entry],
			signingWith: forged ? try Fixture.Signer(Self.suite) : nil)
		return try batch.resolved()
	}

	/// A tree member: a `key_package` leaf from a signed batch.
	private func member(
		_ tag: String, credential: MLS.Credential = identity,
		proposals: [MLS.ProposalType] = [], extensions: [MLS.ExtensionType] = [],
		credentials: [MLS.CredentialType] = [basic]
	) throws -> Slim.ResolvedLeafNode {
		try keyPackage(
			tag, credential: credential, proposals: proposals, extensions: extensions,
			credentials: credentials
		).leaf
	}

	private func updateLeaf(
		_ tag: String, from sender: UInt32, bound: UInt32? = nil,
		source: MLS.LeafNodeSource = .update, credential: MLS.Credential = identity,
		proposals: [MLS.ProposalType] = [], signedGroupID: Data = groupID
	) throws -> Slim.ResolvedLeafNode {
		if case .keyPackage(let lifetime) = source {
			return try keyPackage(tag, credential: credential, lifetime: lifetime).leaf
		}
		let signer = try world.signer("sig-\(tag)", credential: credential)
		let (leaf, objects) = try Fixture.signedLeaf(
			signer, source: source,
			placement: .inGroup(
				groupID: signedGroupID,
				leafIndex: MLS.LeafIndex(value: bound ?? sender)),
			encryptionKey: try world.key(tag),
			capabilities: world.capabilities(
				proposals: proposals, extensions: [], credentials: [Self.basic]))
		return try Slim.ResolvedLeafNode(
			resolving: leaf, from: Fixture.resolver(objects, using: world.provider),
			using: world.provider)
	}

	private func update(
		_ tag: String, from sender: UInt32, bound: UInt32? = nil,
		source: MLS.LeafNodeSource = .update, credential: MLS.Credential = identity,
		proposals: [MLS.ProposalType] = [], signedGroupID: Data = groupID
	) throws -> Entry {
		(
			.update(
				try updateLeaf(
					tag, from: sender, bound: bound, source: source,
					credential: credential,
					proposals: proposals, signedGroupID: signedGroupID)),
			.member(index(sender))
		)
	}

	private func index(_ value: UInt32) -> MLS.LeafIndex { MLS.LeafIndex(value: value) }
	private func sender(_ value: UInt32) -> MLS.Sender { .member(index(value)) }

	private func tree(_ leaves: [Slim.ResolvedLeafNode?]) throws -> (
		tree: Tree, members: [MLS.LeafIndex: View]
	) {
		let first = try #require(leaves.first ?? nil)
		let placeholder = try Projection.storage(for: first).record
		var tree = Tree(singleLeaf: placeholder)
		for leaf in leaves.dropFirst() {
			_ = try tree.insertLeaf(
				try leaf.map { try Projection.storage(for: $0).record }
					?? placeholder)
		}
		var members: [MLS.LeafIndex: View] = [:]
		for (offset, leaf) in leaves.enumerated() {
			let leafIndex = index(UInt32(offset))
			if let leaf {
				members[leafIndex] = leaf.view
			} else {
				try tree.setLeaf(leafIndex, to: nil)
			}
		}
		return (tree, members)
	}

	private func four() throws -> (tree: Tree, members: [MLS.LeafIndex: View]) {
		try tree(["a", "b", "c", "d"].map { try member($0) })
	}

	private func validate(
		_ proposals: [Entry], committer: UInt32 = 0,
		tree: (tree: Tree, members: [MLS.LeafIndex: View])? = nil,
		requirements: MLS.RequiredCapabilities? = nil, currentTime: UInt64? = nil
	) throws -> [(leaf: MLS.LeafIndex, old: View, new: View)] {
		let resolved = try tree ?? four()
		return try Projection.validateProposalList(
			proposals.map { (proposal: $0.0, sender: $0.1) },
			committer: index(committer),
			tree: resolved.tree, memberViews: resolved.members,
			groupContext: MLS.GroupContext(
				version: .mls10, cipherSuite: Self.suite, groupID: Self.groupID,
				epoch: 1,
				treeHash: Data(), confirmedTranscriptHash: Data(), extensions: []),
			groupRequirements: requirements, currentTime: currentTime,
			provider: world.provider)
	}

	private func ref(_ tag: String) throws -> Slim.HPKEPublicKeyRef {
		try .compute(for: try world.key(tag), using: world.provider)
	}

	// MARK: Tests

	@Test("The member roster covers every non-blank leaf")
	func rosterCoversEveryNonBlankLeaf() throws {
		let resolved = try tree([
			try member("a"), nil,
			try member(
				"c", credential: .other(type: Self.x509, data: Data()),
				credentials: [Self.basic, Self.x509]),
		])
		let roster = Projection.memberRoster(of: resolved.members)
		#expect(Set(roster.byLeaf.keys) == [index(0), index(2)])
		#expect(roster.credentialTypes == [Self.basic, Self.x509])
		#expect(roster.byLeaf[index(2)]?.credentials == [Self.basic, Self.x509])
	}

	@Test("An Add is validated by the profile against the roster and time")
	func addIsValidatedByTheProfileAgainstTheRosterAndTime() throws {
		func add(_ keyPackage: Slim.ResolvedKeyPackage) -> [Entry] {
			[(.add(keyPackage), .newMemberCommit)]
		}
		_ = try validate(add(try keyPackage("e")))

		let unsigned = try keyPackage("e", forged: true)
		expectSignatureFailure { _ = try validate(add(unsigned)) }

		let timed = try keyPackage(
			"e", lifetime: MLS.Lifetime(notBefore: 100, notAfter: 200))
		_ = try validate(add(timed))
		_ = try validate(add(timed), currentTime: 150)
		#expect(throws: MLS.GroupError.leafNodeLifetimeOutOfRange) {
			try validate(add(timed), currentTime: 300)
		}

		let needsX509 = try keyPackage(
			"e", credential: .other(type: Self.x509, data: Data()),
			credentials: [Self.x509])
		#expect(throws: MLS.GroupError.credentialTypeUnsupportedByMember) {
			try validate(add(needsX509))
		}
		let x509Member = try tree([
			try member("a"),
			try member(
				"b", credential: .other(type: Self.x509, data: Data()),
				credentials: [Self.basic, Self.x509]),
		])
		#expect(throws: MLS.GroupError.memberCredentialUnsupportedByLeaf) {
			try validate(add(try keyPackage("e")), tree: x509Member)
		}
		#expect(throws: MLS.GroupError.requiredCapabilitiesNotMet) {
			try validate(
				add(try keyPackage("e")),
				requirements: MLS.RequiredCapabilities(
					extensionTypes: [MLS.ExtensionType(rawValue: 0xF001)]))
		}
	}

	@Test("An Update verifies a signature bound to the sender's leaf")
	func updateVerifiesSignatureBoundToSenderLeaf() throws {
		_ = try validate([try update("b2", from: 1)])
		expectSignatureFailure {
			_ = try validate([try update("b2", from: 1, bound: 2)])
		}
		let otherGroup = try update("b2", from: 1, signedGroupID: Data("other".utf8))
		expectSignatureFailure { _ = try validate([otherGroup]) }
	}

	@Test("An Update runs leaf policy against the replaced leaf")
	func updateRunsLeafPolicyAgainstReplacedLeaf() throws {
		#expect(throws: MLS.GroupError.updateDidNotChangeEncryptionKey) {
			try validate([try update("b", from: 1)])
		}
		#expect(throws: MLS.GroupError.wrongLeafNodeSource) {
			try validate([
				try update("b2", from: 1, source: .commit(parentHash: Data()))
			])
		}
		let lifetime = MLS.LeafNodeSource.keyPackage(
			MLS.Lifetime(notBefore: 100, notAfter: 200))
		#expect(throws: MLS.GroupError.wrongLeafNodeSource) {
			try validate(
				[try update("b2", from: 1, source: lifetime)], currentTime: 150)
		}
		#expect(throws: MLS.GroupError.requiredCapabilitiesNotMet) {
			try validate(
				[try update("b2", from: 1)],
				requirements: MLS.RequiredCapabilities(proposalTypes: [
					Self.customType
				]))
		}
	}

	@Test("Update checks run in order")
	func updateChecksRunInOrder() throws {
		let blank = try tree([try member("a"), nil, try member("c")])
		#expect(throws: MLS.GroupError.unsupportedSender) {
			try validate([(try update("x", from: 0).0, .external(0))])
		}
		#expect(throws: MLS.GroupError.updateByCommitter) {
			try validate(
				[try update("b", from: 1, bound: 9)], committer: 1, tree: blank)
		}
		#expect(throws: MLS.GroupError.updateFromNonMember(leaf: index(1))) {
			try validate([try update("b", from: 1, bound: 9)], tree: blank)
		}
		#expect(throws: MLS.GroupError.duplicateProposalForLeaf(leaf: index(1))) {
			try validate([
				try update("b2", from: 1), try update("b", from: 1, bound: 9),
			])
		}
		expectSignatureFailure {
			_ = try validate([try update("b", from: 1, bound: 9)])
		}
		#expect(throws: MLS.GroupError.updateDidNotChangeEncryptionKey) {
			try validate([try update("b", from: 1)])
		}
	}

	@Test("A Remove of the committer is reported before a blank leaf")
	func removeOfCommitterIsReportedBeforeBlankLeaf() throws {
		let resolved = try tree([try member("a"), nil, try member("c")])
		#expect(throws: MLS.GroupError.removeOfCommitter) {
			try validate([(.remove(index(1)), sender(1))], committer: 1, tree: resolved)
		}
	}

	@Test("An Update from a non-member sender is rejected")
	func rejectsUpdateFromNonMemberSender() throws {
		for sender in [MLS.Sender.external(0), .newMemberCommit, .newMemberProposal] {
			#expect(throws: MLS.GroupError.unsupportedSender) {
				try validate([(try update("b2", from: 1).0, sender)])
			}
		}
	}

	@Test("An Update by the committer is rejected")
	func rejectsUpdateByCommitter() throws {
		#expect(throws: MLS.GroupError.updateByCommitter) {
			try validate([try update("a2", from: 0)])
		}
	}

	@Test("A Remove of the committer is rejected")
	func rejectsRemoveOfCommitter() throws {
		#expect(throws: MLS.GroupError.removeOfCommitter) {
			try validate([(.remove(index(0)), sender(1))])
		}
	}

	@Test("A Remove of a non-member is rejected")
	func rejectsRemoveOfNonMember() throws {
		let resolved = try tree([try member("a"), nil, try member("c")])
		#expect(throws: MLS.GroupError.removeOfNonMember(leaf: index(1))) {
			try validate([(.remove(index(1)), sender(0))], tree: resolved)
		}
	}

	@Test("Two proposals for one leaf are rejected")
	func rejectsTwoProposalsForOneLeaf() throws {
		#expect(throws: MLS.GroupError.duplicateProposalForLeaf(leaf: index(2))) {
			try validate([
				(.remove(index(2)), sender(0)), (.remove(index(2)), sender(1)),
			])
		}
		#expect(throws: MLS.GroupError.duplicateProposalForLeaf(leaf: index(1))) {
			try validate([try update("b2", from: 1), (.remove(index(1)), sender(0))])
		}
	}

	@Test("A PSK with the wrong nonce length is rejected")
	func rejectsPskWithWrongNonceLength() throws {
		let psk = MLS.PreSharedKeyIdentifier.external(
			pskID: Data("p".utf8), nonce: Data(count: 16))
		#expect(throws: MLS.GroupError.wrongPskNonceLength(expected: 32, actual: 16)) {
			try validate([(.preSharedKey(psk), sender(1))])
		}
		let good = MLS.PreSharedKeyIdentifier.external(
			pskID: Data("p".utf8), nonce: Data(count: 32))
		_ = try validate([(.preSharedKey(good), sender(1))])
	}

	@Test("A repeated PSK is rejected")
	func rejectsRepeatedPsk() throws {
		let psk = MLS.PreSharedKeyIdentifier.external(
			pskID: Data("p".utf8), nonce: Data(count: 32))
		#expect(throws: MLS.GroupError.duplicatePreSharedKey) {
			try validate([
				(.preSharedKey(psk), sender(1)), (.preSharedKey(psk), sender(2)),
			])
		}
	}

	@Test("A second GroupContextExtensions is rejected")
	func rejectsSecondGroupContextExtensions() throws {
		_ = try validate([(.groupContextExtensions([]), sender(1))])
		#expect(throws: MLS.GroupError.multipleGroupContextExtensions) {
			try validate([
				(.groupContextExtensions([]), sender(1)),
				(.groupContextExtensions([]), sender(2)),
			])
		}
	}

	@Test("ExternalInit in a regular commit is rejected")
	func rejectsExternalInit() throws {
		let externalInit = MLS.ExternalInitProposal(kemOutput: Data([1]))
		#expect(throws: MLS.GroupError.externalInitInRegularCommit) {
			try validate([(.externalInit(externalInit), .newMemberCommit)])
		}
	}

	@Test("A custom tree-edit type must be supported by the remaining members")
	func customTreeEditTypeMustBeSupportedByRemainingMembers() throws {
		let custom = Self.customType
		let other = MLS.ProposalType(rawValue: 0xF0F0)
		let lacking = try tree([
			try member("a", proposals: [custom, other]), try member("b"),
			try member("c", proposals: [custom, other]),
		])
		let add: Entry = (.customAdd(custom, try keyPackage("e")), .newMemberCommit)
		#expect(
			throws: MLS.GroupError.proposalTypeNotSupported(
				type: custom, leaf: index(1))
		) {
			try validate([add], tree: lacking)
		}
		let updatedLacking = try tree([
			try member("a", proposals: [custom]), try member("b", proposals: [custom]),
			try member("c"),
		])
		let supportive = try update("c2", from: 2, proposals: [custom])
		#expect(
			throws: MLS.GroupError.proposalTypeNotSupported(
				type: custom, leaf: index(2))
		) {
			try validate([supportive, add], tree: updatedLacking)
		}
		_ = try validate([add, (.remove(index(1)), sender(0))], tree: lacking)
		// A custom add is validated like an add.
		let supporting = try tree([
			try member("a", proposals: [custom]), try member("c", proposals: [custom]),
		])
		let forged: Entry = (
			.customAdd(custom, try keyPackage("e", forged: true)), .newMemberCommit
		)
		expectSignatureFailure { _ = try validate([forged], tree: supporting) }
		#expect(
			throws: MLS.GroupError.proposalTypeNotSupported(type: other, leaf: index(1))
		) {
			try validate([(.custom(other, body: Data()), sender(1))], tree: lacking)
		}
	}

	@Test("Required capabilities bind existing members only with GroupContextExtensions")
	func requiredCapabilitiesBindExistingMembersOnlyWithGroupContextExtensions() throws {
		let custom = Self.customType
		let required = MLS.RequiredCapabilities(proposalTypes: [custom])
		let resolved = try tree([try member("a", proposals: [custom]), try member("b")])
		_ = try validate([], tree: resolved, requirements: required)
		#expect(throws: MLS.GroupError.requiredCapabilitiesNotMet) {
			try validate(
				[(.groupContextExtensions([]), sender(0))], tree: resolved,
				requirements: required)
		}
		_ = try validate(
			[(.groupContextExtensions([]), sender(0)), (.remove(index(1)), sender(0))],
			tree: resolved, requirements: required)
		_ = try validate(
			[(.groupContextExtensions([]), sender(0))], tree: resolved,
			requirements: MLS.RequiredCapabilities(
				extensionTypes: [MLS.ExtensionType(.ratchetTree)],
				proposalTypes: [MLS.ProposalType(.add)]))
		let updated = try update("b2", from: 1, proposals: [custom])
		_ = try validate(
			[(.groupContextExtensions([]), sender(0)), updated], tree: resolved,
			requirements: required)
		for other in [
			MLS.RequiredCapabilities(extensionTypes: [
				MLS.ExtensionType(rawValue: 0xF001)
			]),
			MLS.RequiredCapabilities(credentialTypes: [Self.x509]),
		] {
			#expect(throws: MLS.GroupError.requiredCapabilitiesNotMet) {
				try validate(
					[(.groupContextExtensions([]), sender(0))], tree: resolved,
					requirements: other)
			}
		}
	}

	@Test("The old and new view are returned per Update")
	func returnsOldAndNewViewPerUpdate() throws {
		let changes = try validate([try update("c2", from: 2), try update("b2", from: 1)])
		#expect(changes.map(\.leaf) == [index(2), index(1)])
		#expect(changes[0].old.encryptionKey == (try ref("c")))
		#expect(changes[0].new.encryptionKey == (try ref("c2")))
		#expect(
			changes[1].old.signatureKey
				== (try world.signer("sig-b", credential: Self.identity)).publicKey)
		#expect(
			changes[1].new.signatureKey
				== (try world.signer("sig-b2", credential: Self.identity)).publicKey
		)
	}

	@Test("The updated view comes from the proposed leaf")
	func updatedViewComesFromTheProposedLeaf() throws {
		let credential = MLS.Credential.other(type: Self.basic, data: Data("x".utf8))
		let changes = try validate([try update("b2", from: 1, credential: credential)])
		#expect(changes[0].new.credential == credential)
		#expect(changes[0].old.credential == Self.identity)
	}
}
