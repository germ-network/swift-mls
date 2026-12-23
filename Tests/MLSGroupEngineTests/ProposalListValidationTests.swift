import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSGroupEngine
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import Testing

/// RFC 9420 §12.2 list rules and §12.1 per-proposal checks over a profile
/// that is not RFC 9420.
@Suite struct ProposalListValidationTests {
	private typealias Projection = SyntheticProjection
	private typealias Entry = (SyntheticProposal, MLS.Sender)
	private let customType = SyntheticProposal.leafAddType
	private let x509 = MLS.CredentialType(.x509)

	private var provider: any MLS.CipherSuiteProvider {
		SpyKeyProvider()
	}

	private func index(_ value: UInt32) -> MLS.LeafIndex { MLS.LeafIndex(value: value) }
	private func member(_ value: UInt32) -> MLS.Sender { .member(index(value)) }

	private func group() -> MLS.GroupContext {
		MLS.GroupContext(
			version: .mls10, cipherSuite: .curve25519Aes128, groupID: syntheticGroupID,
			epoch: 1, treeHash: Data(), confirmedTranscriptHash: Data(), extensions: [])
	}

	private func four() throws -> MLS.TreeKEM.RatchetTree<TagSlot> {
		try syntheticTree(["a", "b", "c", "d"].map { syntheticLeaf($0) })
	}

	private func validate(
		_ proposals: [Entry], committer: UInt32 = 0,
		tree: MLS.TreeKEM.RatchetTree<TagSlot>? = nil,
		requirements: MLS.RequiredCapabilities? = nil, currentTime: UInt64? = nil
	) throws -> [(
		leaf: MLS.LeafIndex, old: MLS.GroupEngine.LeafView<TagSlot>,
		new: MLS.GroupEngine.LeafView<TagSlot>
	)] {
		let resolvedTree = try tree ?? four()
		return try Projection.validateProposalList(
			proposals.map { (proposal: $0.0, sender: $0.1) },
			committer: index(committer),
			tree: resolvedTree, memberViews: try syntheticMembers(of: resolvedTree),
			groupContext: group(),
			groupRequirements: requirements, currentTime: currentTime,
			provider: provider)
	}

	private func update(
		_ key: String, from sender: UInt32, bound boundTo: UInt32? = nil,
		sigKey: String? = nil, source: MLS.LeafNodeSource = .update,
		credential: MLS.Credential = .basic(identity: Data("id".utf8))
	) -> Entry {
		(
			.update(
				syntheticLeaf(
					key, sigKey: sigKey, credential: credential, source: source,
					signedLeafIndex: boundTo ?? sender)), member(sender)
		)
	}

	@Test
	func rosterCoversEveryNonBlankLeaf() throws {
		let tree = try syntheticTree([
			syntheticLeaf("a"), nil,
			syntheticLeaf(
				"c", credential: .other(type: x509, data: Data()),
				credentials: [MLS.CredentialType(.basic), x509]),
		])
		let roster = Projection.memberRoster(of: try syntheticMembers(of: tree))
		#expect(Set(roster.byLeaf.keys) == [index(0), index(2)])
		#expect(roster.credentialTypes == [MLS.CredentialType(.basic), x509])
		#expect(roster.byLeaf[index(2)]?.credentials == [MLS.CredentialType(.basic), x509])
	}

	@Test
	func addIsValidatedByTheProfileAgainstTheRosterAndTime() throws {
		let add = { (leaf: SyntheticLeaf) -> [Entry] in
			[(.add(syntheticKeyPackage(leaf)), .newMemberCommit)]
		}
		_ = try validate(add(syntheticLeaf("e")))

		var unsigned = syntheticKeyPackage(syntheticLeaf("e"))
		unsigned.signatureVerifies = false
		#expect(throws: SyntheticError.badKeyPackageSignature) {
			try validate([(.add(unsigned), .newMemberCommit)])
		}

		let timed = syntheticLeaf(
			"e", source: .keyPackage(MLS.Lifetime(notBefore: 100, notAfter: 200)))
		_ = try validate(add(timed))
		_ = try validate(add(timed), currentTime: 150)
		#expect(throws: MLS.GroupError.leafNodeLifetimeOutOfRange) {
			try validate(add(timed), currentTime: 300)
		}

		let needsX509 = syntheticLeaf(
			"e", credential: .other(type: x509, data: Data()),
			credentials: [x509])
		#expect(throws: MLS.GroupError.credentialTypeUnsupportedByMember) {
			try validate(add(needsX509))
		}
		let x509Member = try syntheticTree([
			syntheticLeaf("a"),
			syntheticLeaf(
				"b", credential: .other(type: x509, data: Data()),
				credentials: [MLS.CredentialType(.basic), x509]),
		])
		#expect(throws: MLS.GroupError.memberCredentialUnsupportedByLeaf) {
			try validate(add(syntheticLeaf("e")), tree: x509Member)
		}
		#expect(throws: MLS.GroupError.requiredCapabilitiesNotMet) {
			try validate(
				add(syntheticLeaf("e")),
				requirements: MLS.RequiredCapabilities(
					extensionTypes: [MLS.ExtensionType(rawValue: 0xF001)]))
		}
	}

	@Test
	func updateVerifiesSignatureBoundToSenderLeaf() throws {
		_ = try validate([update("b2", from: 1)])
		#expect(throws: SyntheticError.badLeafSignature) {
			try validate([update("b2", from: 1, bound: 2)])
		}
		let otherGroup = syntheticLeaf(
			"b2", source: .update, signedGroupID: Data("other".utf8))
		#expect(throws: SyntheticError.badLeafSignature) {
			try validate([(.update(otherGroup), member(1))])
		}
	}

	@Test
	func updateRunsLeafPolicyAgainstReplacedLeaf() throws {
		#expect(throws: MLS.GroupError.updateDidNotChangeEncryptionKey) {
			try validate([update("b", from: 1)])
		}
		#expect(throws: MLS.GroupError.wrongLeafNodeSource) {
			try validate([update("b2", from: 1, source: .commit(parentHash: Data()))])
		}
		let lifetime = MLS.LeafNodeSource.keyPackage(
			MLS.Lifetime(notBefore: 100, notAfter: 200))
		#expect(throws: MLS.GroupError.wrongLeafNodeSource) {
			try validate([update("b2", from: 1, source: lifetime)], currentTime: 150)
		}
		#expect(throws: MLS.GroupError.requiredCapabilitiesNotMet) {
			try validate(
				[update("b2", from: 1)],
				requirements: MLS.RequiredCapabilities(proposalTypes: [customType]))
		}
	}

	@Test
	func updateChecksRunInOrder() throws {
		let blank = try syntheticTree([syntheticLeaf("a"), nil, syntheticLeaf("c")])
		#expect(throws: MLS.GroupError.unsupportedSender) {
			try validate([
				(.update(syntheticLeaf("x", signedLeafIndex: 0)), .external(0))
			])
		}
		#expect(throws: MLS.GroupError.updateByCommitter) {
			try validate([update("b", from: 1, bound: 9)], committer: 1, tree: blank)
		}
		#expect(throws: MLS.GroupError.updateFromNonMember(leaf: index(1))) {
			try validate([update("b", from: 1, bound: 9)], tree: blank)
		}
		#expect(throws: MLS.GroupError.duplicateProposalForLeaf(leaf: index(1))) {
			try validate([update("b2", from: 1), update("b", from: 1, bound: 9)])
		}
		#expect(throws: SyntheticError.badLeafSignature) {
			try validate([update("b", from: 1, bound: 9)])
		}
		#expect(throws: MLS.GroupError.updateDidNotChangeEncryptionKey) {
			try validate([update("b", from: 1)])
		}
	}

	@Test
	func removeOfCommitterIsReportedBeforeBlankLeaf() throws {
		let tree = try syntheticTree([syntheticLeaf("a"), nil, syntheticLeaf("c")])
		#expect(throws: MLS.GroupError.removeOfCommitter) {
			try validate([(.remove(index(1)), member(1))], committer: 1, tree: tree)
		}
	}

	@Test
	func rejectsUpdateFromNonMemberSender() throws {
		for sender in [MLS.Sender.external(0), .newMemberCommit, .newMemberProposal] {
			#expect(throws: MLS.GroupError.unsupportedSender) {
				try validate([(.update(syntheticLeaf("b2")), sender)])
			}
		}
	}

	@Test
	func rejectsUpdateByCommitter() throws {
		#expect(throws: MLS.GroupError.updateByCommitter) {
			try validate([update("a2", from: 0)])
		}
	}

	@Test
	func rejectsRemoveOfCommitter() throws {
		#expect(throws: MLS.GroupError.removeOfCommitter) {
			try validate([(.remove(index(0)), member(1))])
		}
	}

	@Test
	func rejectsRemoveOfNonMember() throws {
		let tree = try syntheticTree([syntheticLeaf("a"), nil, syntheticLeaf("c")])
		#expect(throws: MLS.GroupError.removeOfNonMember(leaf: index(1))) {
			try validate([(.remove(index(1)), member(0))], tree: tree)
		}
	}

	@Test
	func rejectsTwoProposalsForOneLeaf() throws {
		#expect(throws: MLS.GroupError.duplicateProposalForLeaf(leaf: index(2))) {
			try validate([
				(.remove(index(2)), member(0)), (.remove(index(2)), member(1)),
			])
		}
		#expect(throws: MLS.GroupError.duplicateProposalForLeaf(leaf: index(1))) {
			try validate([update("b2", from: 1), (.remove(index(1)), member(0))])
		}
	}

	@Test
	func rejectsPskWithWrongNonceLength() throws {
		let psk = MLS.PreSharedKeyIdentifier.external(
			pskID: Data("p".utf8), nonce: Data(count: 16))
		#expect(throws: MLS.GroupError.wrongPskNonceLength(expected: 32, actual: 16)) {
			try validate([(.preSharedKey(psk), member(1))])
		}
		let good = MLS.PreSharedKeyIdentifier.external(
			pskID: Data("p".utf8), nonce: Data(count: 32))
		_ = try validate([(.preSharedKey(good), member(1))])
	}

	@Test
	func rejectsRepeatedPsk() throws {
		let psk = MLS.PreSharedKeyIdentifier.external(
			pskID: Data("p".utf8), nonce: Data(count: 32))
		#expect(throws: MLS.GroupError.duplicatePreSharedKey) {
			try validate([
				(.preSharedKey(psk), member(1)), (.preSharedKey(psk), member(2)),
			])
		}
	}

	@Test
	func rejectsSecondGroupContextExtensions() throws {
		_ = try validate([(.groupContextExtensions([]), member(1))])
		#expect(throws: MLS.GroupError.multipleGroupContextExtensions) {
			try validate([
				(.groupContextExtensions([]), member(1)),
				(.groupContextExtensions([]), member(2)),
			])
		}
	}

	@Test
	func rejectsExternalInit() throws {
		#expect(throws: MLS.GroupError.externalInitInRegularCommit) {
			try validate([(.externalInit, .newMemberCommit)])
		}
	}

	@Test
	func customTreeEditTypeMustBeSupportedByRemainingMembers() throws {
		let other = MLS.ProposalType(rawValue: 0xF0F0)
		let lacking = try syntheticTree([
			syntheticLeaf("a", capabilityProposals: [customType, other]),
			syntheticLeaf("b"),
			syntheticLeaf("c", capabilityProposals: [customType, other]),
		])
		let add = Entry(.leafAdd(syntheticKeyPackage(syntheticLeaf("e"))), .newMemberCommit)
		#expect(
			throws: MLS.GroupError.proposalTypeNotSupported(
				type: customType, leaf: index(1))
		) {
			try validate([add], tree: lacking)
		}
		let updatedLacking = try syntheticTree([
			syntheticLeaf("a", capabilityProposals: [customType]),
			syntheticLeaf("b", capabilityProposals: [customType]),
			syntheticLeaf("c"),
		])
		let supportive = syntheticLeaf(
			"c2", capabilityProposals: [customType], source: .update, signedLeafIndex: 2
		)
		#expect(
			throws: MLS.GroupError.proposalTypeNotSupported(
				type: customType, leaf: index(2))
		) {
			try validate([(.update(supportive), member(2)), add], tree: updatedLacking)
		}
		_ = try validate([add, (.remove(index(1)), member(0))], tree: lacking)
		#expect(
			throws: MLS.GroupError.proposalTypeNotSupported(type: other, leaf: index(1))
		) {
			try validate([(.opaque(other), member(1))], tree: lacking)
		}
	}

	@Test
	func requiredCapabilitiesBindExistingMembersOnlyWithGroupContextExtensions() throws {
		let required = MLS.RequiredCapabilities(proposalTypes: [customType])
		let tree = try syntheticTree([
			syntheticLeaf("a", capabilityProposals: [customType]), syntheticLeaf("b"),
		])
		_ = try validate([], tree: tree, requirements: required)
		#expect(throws: MLS.GroupError.requiredCapabilitiesNotMet) {
			try validate(
				[(.groupContextExtensions([]), member(0))], tree: tree,
				requirements: required)
		}
		_ = try validate(
			[(.groupContextExtensions([]), member(0)), (.remove(index(1)), member(0))],
			tree: tree, requirements: required)
		_ = try validate(
			[(.groupContextExtensions([]), member(0))], tree: tree,
			requirements: MLS.RequiredCapabilities(
				extensionTypes: [MLS.ExtensionType(.ratchetTree)],
				proposalTypes: [MLS.ProposalType(.add)]))
		let updated = (
			SyntheticProposal.update(
				syntheticLeaf(
					"b2", capabilityProposals: [customType], source: .update,
					signedLeafIndex: 1)),
			member(1)
		)
		_ = try validate(
			[(.groupContextExtensions([]), member(0)), updated], tree: tree,
			requirements: required)
		for other in [
			MLS.RequiredCapabilities(extensionTypes: [
				MLS.ExtensionType(rawValue: 0xF001)
			]),
			MLS.RequiredCapabilities(credentialTypes: [x509]),
		] {
			#expect(throws: MLS.GroupError.requiredCapabilitiesNotMet) {
				try validate(
					[(.groupContextExtensions([]), member(0))], tree: tree,
					requirements: other)
			}
		}
	}

	@Test
	func returnsOldAndNewViewPerUpdate() throws {
		let changes = try validate([update("c2", from: 2), update("b2", from: 1)])
		#expect(changes.map(\.leaf) == [index(2), index(1)])
		#expect(changes[0].old.encryptionKey == TagSlot(Data("c".utf8)))
		#expect(changes[0].new.encryptionKey == TagSlot(Data("c2".utf8)))
		#expect(changes[1].old.signatureKey == MLS.SignaturePublicKey(Data("sig-b".utf8)))
		#expect(changes[1].new.signatureKey == MLS.SignaturePublicKey(Data("sig-b2".utf8)))
	}

	@Test
	func updatedViewComesFromTheProposedLeaf() throws {
		let credential = MLS.Credential.other(
			type: MLS.CredentialType(.basic), data: Data("x".utf8))
		let changes = try validate([update("b2", from: 1, credential: credential)])
		#expect(changes[0].new.credential == credential)
		#expect(changes[0].old.credential == .basic(identity: Data("id".utf8)))
	}
}
