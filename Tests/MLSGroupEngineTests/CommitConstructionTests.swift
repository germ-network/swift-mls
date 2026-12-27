import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSGroupEngine
import MLSKeySchedule
import MLSTreeKEM
import MLSVocabulary
import SecretBytes
import Testing

/// Commit construction over a profile that is not RFC 9420: the order the
/// engine calls the profile's closures in, and that what it builds is what a
/// receiving engine accepts.
@Suite struct CommitConstructionTests {
	typealias Core = MLS.GroupEngine.Core<SyntheticProjection>
	typealias Keys = (secret: MLS.HpkeSecretKey, publicKey: MLS.HpkePublicKey)

	private func index(_ value: UInt32) -> MLS.LeafIndex { MLS.LeafIndex(value: value) }

	/// What the closures observed, in call order.
	final class Trace {
		var events: [String] = []
		var parentHash: Data?
		var signedLeaf: SyntheticLeaf?
		var framedPath:
			(leaf: SyntheticLeaf, nodes: [MLS.TreeKEM.PathNode<MLS.HpkePublicKey>])?
		var framedCalls = 0
		var askedNodes: [UInt32] = []
		var treeAtSigning: MLS.TreeKEM.RatchetTree<TagSlot>?
		var transcriptInput = Data("commit".utf8)
	}

	/// A group whose leaves hold real HPKE keys (a slot is its key's bytes),
	/// with every leaf in `locals` held by this device.
	struct Group {
		var core: Core
		var memberships: [MLS.Membership]
		let provider: SpyKeyProvider
		let keys: [Keys]
	}

	private func makeGroup(
		leaves: Int, locals: [UInt32], rejected: Set<MLS.HpkePublicKey> = []
	) throws -> Group {
		let provider = SpyKeyProvider(rejectedKeys: rejected)
		let keys = try (0..<leaves).map { _ in try provider.hpkeGenerateKeyPair() }
		let synthetic = (0..<leaves).map { i -> SyntheticLeaf in
			var leaf = syntheticLeaf("m\(i)", at: UInt32(i))
			leaf.view.encryptionKey = TagSlot(keys[i].1.data)
			return leaf
		}
		let epochSecrets = MLS.EpochSecrets(
			restoringInitSecret: try SecretBytes(bytes: Data(repeating: 1, count: 32)),
			exporterSecret: try SecretBytes(bytes: Data(repeating: 2, count: 32)),
			epochAuthenticator: Data(repeating: 3, count: 32),
			membershipKey: try SecretBytes(bytes: Data(repeating: 4, count: 32)))
		let tree = try syntheticTree(synthetic)
		let core = Core(
			context: MLS.GroupContext(
				version: .mls10, cipherSuite: .curve25519Aes128,
				groupID: syntheticGroupID, epoch: 1, treeHash: Data(),
				confirmedTranscriptHash: Data(), extensions: []),
			tree: tree, memberViews: try syntheticMembers(of: tree),
			interimTranscriptHash: Data(),
			epoch: epochSecrets, resumptionPsks: [:], messageSecrets: [:])
		let memberships = locals.map {
			MLS.Membership(leafIndex: index($0), secretKeys: [2 * $0: keys[Int($0)].0])
		}
		return Group(core: core, memberships: memberships, provider: provider, keys: keys)
	}

	private func randomness(
		_ group: Group, leafKey: Keys? = nil
	) throws -> (
		firstPathSecret: SecretBytes, leafKey: MLS.HpkePublicKey,
		leafSecretKey: MLS.HpkeSecretKey
	) {
		let keys = try leafKey ?? group.provider.hpkeGenerateKeyPair()
		return (
			try SecretBytes(bytes: group.provider.randomBytes(32)), keys.1, keys.0
		)
	}

	private func list(
		_ committer: UInt32, _ proposals: [SyntheticProposal]
	) -> [(proposal: SyntheticProposal, sender: MLS.Sender)] {
		proposals.map { ($0, .member(index(committer))) }
	}

	private func newMember() -> SyntheticProposal {
		.add(syntheticKeyPackage(syntheticLeaf("new", at: 9)))
	}

	/// Construct with test closures: `signLeaf` builds the committer's leaf
	/// from the randomness' key, `frame` records its path and returns
	/// `trace.transcriptInput`, `keyFor` is the slot's own key.
	private func construct(
		_ group: Group, committer: UInt32 = 0, proposals: [SyntheticProposal] = [],
		path: (
			firstPathSecret: SecretBytes, leafKey: MLS.HpkePublicKey,
			leafSecretKey: MLS.HpkeSecretKey
		)?? = .none,
		requiresPath: Bool = false, locals: [MLS.Membership]? = nil,
		migrated: [MLS.HpkePublicKey: MLS.HpkeSecretKey] = [:],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil },
		trace: Trace = Trace(),
		keyFor: ((UInt32, TagSlot) -> MLS.HpkePublicKey?)? = nil,
		tweakLeaf: (inout SyntheticLeaf) -> Void = { _ in }
	) throws -> MLS.GroupEngine.ConstructedCommit<SyntheticProjection> {
		let pathRandomness = try path ?? randomness(group)
		return try group.core.constructedCommit(
			committer: index(committer), proposals: self.list(committer, proposals),
			pathRandomness: pathRandomness, requiresPath: requiresPath,
			memberships: locals ?? group.memberships, migratedUpdateSecrets: migrated,
			psk: psk, currentTime: nil, provider: group.provider,
			keyFor: { node, slot in
				trace.askedNodes.append(node)
				if let keyFor { return keyFor(node, slot) }
				return MLS.HpkePublicKey(slot.tag)
			},
			signLeaf: { parentHash, tree, _ in
				trace.events.append("signLeaf")
				trace.parentHash = parentHash
				trace.treeAtSigning = tree
				var leaf = syntheticLeaf(
					"m\(committer)", at: committer,
					source: .commit(parentHash: parentHash))
				leaf.view.encryptionKey = TagSlot(
					pathRandomness?.leafKey.data ?? Data())
				tweakLeaf(&leaf)
				trace.signedLeaf = leaf
				return leaf
			},
			frame: { framed in
				trace.events.append("frame")
				trace.framedCalls += 1
				trace.framedPath = framed.map { ($0.leaf, $0.nodes) }
				return trace.transcriptInput
			})
	}

	/// The commit a receiving engine is handed for what `trace` observed.
	private func input(
		_ trace: Trace, committer: UInt32 = 0, proposals: [SyntheticProposal] = [],
		tag: MLS.ConfirmationTag
	) -> MLS.GroupEngine.CommitInput<SyntheticProjection> {
		MLS.GroupEngine.CommitInput(
			committer: index(committer), proposals: list(committer, proposals),
			path: trace.framedPath.map { path in
				(
					path.leaf,
					path.nodes.map {
						(
							node: MLS.TreeKEM.PathNode(
								encryptionKey: TagSlot(
									$0.encryptionKey.data),
								encryptedPathSecrets: $0
									.encryptedPathSecrets),
							publicKey: Optional($0.encryptionKey)
						)
					}
				)
			},
			confirmedTranscriptHashInput: trace.transcriptInput, confirmationTag: tag)
	}

	private func delta(
		_ constructed: consuming MLS.GroupEngine.ConstructedCommit<SyntheticProjection>
	) -> MLS.GroupEngine.EpochDelta<SyntheticProjection> {
		constructed.takeValidated().takeDelta()
	}

	@Test func receivedPathLeafIsStoredAsItsRecordView() throws {
		let nonCanonical = MLS.Credential.other(
			type: MLS.CredentialType(.basic), data: Data("x".utf8))
		let group = try makeGroup(leaves: 2, locals: [0])
		let trace = Trace()
		let constructed = try construct(
			group, trace: trace, tweakLeaf: { $0.view.credential = nonCanonical })
		let receiver = MLS.Membership(
			leafIndex: index(1), secretKeys: [2: group.keys[1].0])

		let received = try group.core.validatedCommit(
			input(trace, tag: constructed.confirmationTag),
			memberships: [receiver], psk: { _ in nil }, currentTime: nil,
			provider: group.provider
		).takeDelta()

		let pathLeaf = try #require(trace.framedPath).leaf
		let recordView = try SyntheticProjection.storage(for: pathLeaf).view
		let stored = received.newMemberViews[index(0)]?.credential
		#expect(stored == recordView.credential)
		#expect(stored != nonCanonical)
	}

	/// The committer's own delta matches what another membership derives by
	/// processing the same commit: same new context (so the provisional tree
	/// hash covered the signed leaf), tree and commit secret.
	@Test func constructedCommitValidatesAtAnotherMembership() throws {
		let group = try makeGroup(leaves: 3, locals: [0])
		let trace = Trace()
		let proposals = [newMember()]
		let constructed = try construct(group, proposals: proposals, trace: trace)
		let tag = constructed.confirmationTag
		let mine = delta(constructed)

		let receiver = MLS.Membership(
			leafIndex: index(1), secretKeys: [2: group.keys[1].0])
		let validated = try group.core.validatedCommit(
			input(trace, proposals: proposals, tag: tag), memberships: [receiver],
			psk: { _ in nil }, currentTime: nil, provider: group.provider)
		let theirs = validated.takeDelta()
		#expect(mine.newContext == theirs.newContext)
		#expect(
			try mine.newTree.treeHash(group.provider)
				== theirs.newTree.treeHash(group.provider))
		#expect(theirs.newSecretKeysByLeaf[index(1)]?[3] != nil)
	}

	/// The parent hash handed to `signLeaf` is the one the installed leaf
	/// carries.
	@Test func leafSigningFollowsParentHash() throws {
		let group = try makeGroup(leaves: 3, locals: [0])
		let trace = Trace()
		let mine = delta(try construct(group, trace: trace))
		let handed = try #require(trace.parentHash)
		#expect(!handed.isEmpty)
		#expect(mine.newTree.leaf(at: index(0))?.parentHash == handed)
		#expect(trace.treeAtSigning?.parent(at: 1) != nil)
	}

	/// A path leaf key equal to the committer's current key is refused before
	/// `signLeaf` is called.
	@Test func reusedCommitterKeyRefusalPrecedesLeafSigning() throws {
		let group = try makeGroup(leaves: 3, locals: [0])
		let trace = Trace()
		#expect(throws: MLS.GroupError.updatePathReusesCommitterKey) {
			_ = try construct(
				group, path: try randomness(group, leafKey: group.keys[0]),
				trace: trace)
		}
		#expect(trace.events.isEmpty)
	}

	/// A path key already in the tree is refused before `signLeaf` is called.
	@Test func freshnessRefusalPrecedesLeafSigning() throws {
		let group = try makeGroup(leaves: 3, locals: [0])
		let trace = Trace()
		#expect(throws: MLS.GroupError.updatePathReusesEncryptionKey) {
			_ = try construct(
				group, path: try randomness(group, leafKey: group.keys[1]),
				trace: trace)
		}
		#expect(trace.events.isEmpty)
	}

	/// An invalid caller-supplied leaf key is refused before `signLeaf` is
	/// called, after the freshness check.
	@Test func invalidLeafKeyRefusalFollowsFreshness() throws {
		let probe = try makeGroup(leaves: 3, locals: [0])
		let fresh = try probe.provider.hpkeGenerateKeyPair()
		let group = try makeGroup(leaves: 3, locals: [0], rejected: [fresh.1])
		let rejectedFresh = Trace()
		#expect(throws: MLS.CryptoError.self) {
			_ = try construct(
				group, path: try randomness(group, leafKey: fresh),
				trace: rejectedFresh)
		}
		#expect(rejectedFresh.events.isEmpty)

		let spy = SpyKeyProvider(rejectedKeys: [probe.keys[1].1])
		let both = Group(
			core: probe.core, memberships: probe.memberships, provider: spy,
			keys: probe.keys)
		let duplicate = Trace()
		#expect(throws: MLS.GroupError.updatePathReusesEncryptionKey) {
			_ = try construct(
				both, path: try randomness(both, leafKey: probe.keys[1]),
				trace: duplicate)
		}
		#expect(duplicate.events.isEmpty)
		#expect(!spy.validatedKeys.contains(probe.keys[1].1))
	}

	/// A leaf that fails signature verification is refused before it is
	/// installed, and `frame` is never called.
	@Test func unverifiableSignedLeafPrecedesFraming() throws {
		let group = try makeGroup(leaves: 3, locals: [0])
		let trace = Trace()
		#expect(throws: SyntheticError.badLeafSignature) {
			_ = try construct(
				group, trace: trace, tweakLeaf: { $0.signedLeafIndex = index(2) })
		}
		#expect(trace.events == ["signLeaf"])
	}

	/// A copath recipient `keyFor` cannot resolve fails the commit with
	/// `unresolvedEncryptionKeys` before `frame` is called.
	@Test func unresolvedRecipientKeyPrecedesFraming() throws {
		let group = try makeGroup(leaves: 3, locals: [0])
		let trace = Trace()
		#expect(throws: MLS.TreeKEM.TreeError.unresolvedEncryptionKeys(nodes: [2, 4])) {
			_ = try construct(group, trace: trace, keyFor: { _, _ in nil })
		}
		#expect(trace.events == ["signLeaf"])
	}

	/// `keyFor` is never asked for a leaf this commit adds.
	@Test func addedLeafIsNeverAPathRecipient() throws {
		let group = try makeGroup(leaves: 3, locals: [0])
		let trace = Trace()
		_ = try construct(group, proposals: [newMember()], trace: trace)
		#expect(Set(trace.askedNodes) == [2, 4])
	}

	/// `frame` receives exactly the leaf `signLeaf` returned and the path
	/// nodes, once; its bytes feed the confirmed transcript hash.
	@Test func framingFollowsSignedLeaf() throws {
		let group = try makeGroup(leaves: 3, locals: [0])
		let trace = Trace()
		trace.transcriptInput = Data("framed bytes".utf8)
		let constructed = try construct(group, trace: trace)
		#expect(trace.events == ["signLeaf", "frame"])
		#expect(trace.framedCalls == 1)
		let framed = try #require(trace.framedPath)
		let signed = try #require(trace.signedLeaf)
		#expect(framed.leaf.view.encryptionKey == signed.view.encryptionKey)
		#expect(framed.leaf.view.source == signed.view.source)
		#expect(framed.nodes.count == 2)
		let expected = try MLS.Framing.confirmedTranscriptHash(
			group.provider, interimBefore: group.core.interimTranscriptHash,
			input: trace.transcriptInput)
		#expect(delta(constructed).newContext.confirmedTranscriptHash == expected)
	}

	/// A pathless commit never calls `signLeaf`, frames with nil, and uses
	/// an all-zero commit secret.
	@Test func pathlessCommitSignsNoLeaf() throws {
		let group = try makeGroup(leaves: 3, locals: [0])
		let trace = Trace()
		let proposals = [newMember()]
		let constructed = try construct(
			group, proposals: proposals, path: .some(nil), trace: trace)
		#expect(trace.events == ["frame"])
		#expect(trace.framedPath == nil)
		#expect(constructed.pathSecrets.isEmpty)
		let tag = constructed.confirmationTag
		// A receiver recomputes the tag from an all-zero commit secret.
		let validated = try group.core.validatedCommit(
			input(trace, proposals: proposals, tag: tag),
			memberships: [
				MLS.Membership(
					leafIndex: index(1), secretKeys: [2: group.keys[1].0])
			], psk: { _ in nil }, currentTime: nil, provider: group.provider)
		_ = validated.takeDelta()
	}

	/// After a pathless commit the committer keeps its parent-node secret
	/// keys, so it can still decap a later path commit.
	@Test func pathlessCommitKeepsCommitterParentKeys() throws {
		var group = try makeGroup(leaves: 3, locals: [0])
		group.memberships[0].secretKeys[1] = group.keys[1].0
		group.memberships[0].secretKeys[3] = group.keys[2].0
		let mine = delta(try construct(group, proposals: [newMember()], path: .some(nil)))
		let kept = try #require(mine.newSecretKeysByLeaf[index(0)])
		#expect(Set(kept.keys) == [0, 1, 3])
	}

	/// After a path commit the committer's new leaf and node secret keys
	/// decap the next path commit from another member.
	@Test func committerKeysDecapTheNextCommit() throws {
		var group = try makeGroup(leaves: 3, locals: [0, 1, 2])
		let path = try randomness(group)
		let first = delta(try construct(group, path: path))
		let installed = try #require(first.newSecretKeysByLeaf[index(0)]?[0])
		#expect(
			installed.data.withUnsafeBytes { Data($0) }
				== path.leafSecretKey.data.withUnsafeBytes { Data($0) })
		(group.core, group.memberships) = try first.apply(
			onto: group.core, memberships: group.memberships)

		// Member 2 commits; member 0 opens the node-1 secret the first commit
		// installed, and member 1, whose node 1 the first commit also filled,
		// opens through it; both agree on the commit secret.
		let second = try construct(group, committer: 2)
		_ = delta(second)
	}

	/// ReInit is refused before list validation and before any closure is
	/// called, and wins over ExternalInit in the same list.
	@Test func reInitRefusalPrecedesListValidation() throws {
		let group = try makeGroup(leaves: 3, locals: [0])
		let trace = Trace()
		#expect(throws: MLS.GroupError.unsupportedReInit) {
			_ = try construct(
				group, proposals: [.externalInit, .remove(index(99)), .reInit],
				trace: trace)
		}
		#expect(trace.events.isEmpty)
	}

	/// ExternalInit is refused before list validation and before any closure
	/// is called.
	@Test func externalInitRefusalPrecedesListValidation() throws {
		let group = try makeGroup(leaves: 3, locals: [0])
		let trace = Trace()
		#expect(throws: MLS.GroupError.externalInitInRegularCommit) {
			_ = try construct(
				group, proposals: [.remove(index(99)), .externalInit], trace: trace)
		}
		#expect(trace.events.isEmpty)
	}

	/// A custom proposal at a default type, or a custom and typed proposal at
	/// one code point, is refused before any closure is called.
	@Test func customProposalTypeRefusalsPrecedeListValidation() throws {
		let group = try makeGroup(leaves: 3, locals: [0])
		let trace = Trace()
		let defaultType = MLS.ProposalType(.add)
		#expect(throws: MLS.GroupError.customProposalUsesDefaultType(defaultType)) {
			_ = try construct(
				group, proposals: [.remove(index(99)), .opaque(defaultType)],
				trace: trace)
		}
		#expect(
			throws: MLS.GroupError.customProposalConflictsWithTypedArm(
				SyntheticProposal.leafAddType)
		) {
			_ = try construct(
				group,
				proposals: [
					.remove(index(99)),
					.leafAdd(syntheticKeyPackage(syntheticLeaf("x"))),
					.opaque(SyntheticProposal.leafAddType),
				], trace: trace)
		}
		#expect(trace.events.isEmpty)
	}

	/// Duplicate extension types in a GroupContextExtensions proposal are
	/// refused before its required capabilities are parsed.
	@Test func duplicateExtensionTypeRefusalPrecedesRequirementsParse() throws {
		let group = try makeGroup(leaves: 3, locals: [0])
		let type = MLS.ExtensionType(.requiredCapabilities)
		let malformed = MLS.Extension(type: type, data: Data([0xFF]))
		#expect(throws: MLS.WireError.duplicateExtensionType(type)) {
			_ = try construct(
				group, proposals: [.groupContextExtensions([malformed, malformed])])
		}
	}

	/// A commit whose proposals need a path and has none is refused after
	/// PSK resolution.
	@Test func pathRequiredByProposalsFollowsPskResolution() throws {
		let group = try makeGroup(leaves: 3, locals: [0])
		let pskID = MLS.PreSharedKeyIdentifier.external(
			pskID: Data("missing".utf8),
			nonce: Data(repeating: 5, count: group.provider.hashSize))
		let proposals: [SyntheticProposal] = [.preSharedKey(pskID), .remove(index(2))]
		#expect(throws: MLS.GroupError.unresolvedPreSharedKey) {
			_ = try construct(group, proposals: proposals, path: .some(nil))
		}
		#expect(throws: MLS.GroupError.pathRequired) {
			_ = try construct(
				group, proposals: proposals, path: .some(nil),
				psk: { _ in try SecretBytes(bytes: Data(repeating: 6, count: 32)) })
		}
	}

	/// `requiresPath` without path randomness is refused as path-required.
	@Test func requiresPathWithoutPathIsRefused() throws {
		let group = try makeGroup(leaves: 3, locals: [0])
		#expect(throws: MLS.GroupError.pathRequired) {
			_ = try construct(
				group, proposals: [newMember()], path: .some(nil),
				requiresPath: true)
		}
		_ = try construct(group, proposals: [newMember()], path: .some(nil))
	}

	/// A pathless commit leaves every other local membership its keys.
	@Test func pathlessCommitKeepsSiblingKeys() throws {
		let group = try makeGroup(leaves: 3, locals: [0, 1])
		let mine = delta(try construct(group, proposals: [newMember()], path: .some(nil)))
		#expect(Set(try #require(mine.newSecretKeysByLeaf[index(1)]).keys) == [2])
		let (core, memberships) = try mine.apply(
			onto: group.core, memberships: group.memberships)
		#expect(memberships.count == 2)
		#expect(core.context.epoch == 2)
	}

	/// Every surviving local membership other than the committer decaps the
	/// path to the committer's commit secret.
	@Test func otherLocalMembershipsDecapTheSamePath() throws {
		let group = try makeGroup(leaves: 3, locals: [0, 1, 2])
		let mine = delta(try construct(group))
		for leaf: UInt32 in 0...2 {
			let keys = try #require(mine.newSecretKeysByLeaf[index(leaf)])
			#expect(keys[3] != nil)
			#expect(keys[2 * leaf] != nil)
		}
	}

	/// A local membership the commit removes gets no keys.
	@Test func removedLocalMembershipGetsNoKeys() throws {
		let group = try makeGroup(leaves: 3, locals: [0, 1])
		let mine = delta(try construct(group, proposals: [.remove(index(1))]))
		#expect(mine.removedMemberships == [index(1)])
		#expect(mine.newSecretKeysByLeaf[index(1)] == nil)
		#expect(mine.newSecretKeysByLeaf[index(0)] != nil)
	}

	/// A sibling membership that cannot decap fails the commit after `frame`.
	@Test func siblingDecapFailureFollowsFraming() throws {
		var group = try makeGroup(leaves: 3, locals: [0, 1])
		group.memberships[1].secretKeys = [:]
		let trace = Trace()
		#expect(throws: (any Error).self) {
			_ = try construct(group, trace: trace)
		}
		#expect(trace.events == ["signLeaf", "frame"])
	}

	/// A migrated Update secret reaches a sibling membership's decap.
	@Test func migratedUpdateSecretReachesSiblingDecap() throws {
		var group = try makeGroup(leaves: 3, locals: [0, 1])
		group.memberships[1].secretKeys = [:]
		#expect(throws: (any Error).self) {
			_ = try construct(group)
		}
		let mine = delta(
			try construct(group, migrated: [group.keys[1].1: group.keys[1].0]))
		#expect(mine.newSecretKeysByLeaf[index(1)]?[2] != nil)
	}

	/// An added leaf gets the path secret at its lowest common ancestor with
	/// the committer; a pathless commit gives none.
	@Test func addedLeafGetsAncestorPathSecret() throws {
		let group = try makeGroup(leaves: 3, locals: [0])
		let constructed = try construct(group, proposals: [newMember()])
		let secret = try #require(constructed.pathSecrets[index(3)])
		#expect(constructed.pathSecrets.count == 1)
		let (_, publicKey) = try MLS.TreeKEM.nodeKeyPair(
			group.provider, pathSecret: secret)
		let root = try #require(delta(constructed).newTree.parent(at: 3))
		#expect(root.encryptionKey == TagSlot(publicKey.data))

		let low = try makeGroup(leaves: 3, locals: [2])
		let fromLeaf2 = try construct(low, committer: 2, proposals: [newMember()])
		let lowSecret = try #require(fromLeaf2.pathSecrets[index(3)])
		let (_, lowKey) = try MLS.TreeKEM.nodeKeyPair(low.provider, pathSecret: lowSecret)
		let lowParent = try #require(delta(fromLeaf2).newTree.parent(at: 5))
		#expect(lowParent.encryptionKey == TagSlot(lowKey.data))

		let pathless = try construct(group, proposals: [newMember()], path: .some(nil))
		#expect(pathless.pathSecrets.isEmpty)
		#expect(pathless.addedLeaves == [index(3)])
	}

	/// A committer that is not among `memberships` is refused.
	@Test func committerOutsideMembershipsIsRefused() throws {
		let group = try makeGroup(leaves: 3, locals: [1])
		let trace = Trace()
		#expect(throws: MLS.GroupError.membershipMismatch) {
			_ = try construct(group, committer: 0, trace: trace)
		}
		#expect(trace.events.isEmpty)
	}

	/// Property: `frame` receives each path node's resolved `MLS.HpkePublicKey`,
	/// and each key commits to the node's slot installed in `newTree`.
	@Test func frameReceivesResolvedPathKeys() throws {
		let group = try makeGroup(leaves: 3, locals: [0])
		let trace = Trace()
		let constructed = try construct(group, trace: trace)
		let framed = try #require(trace.framedPath)
		#expect(framed.nodes.count == 2)
		let newTree = delta(constructed).newTree
		let parent1 = try #require(newTree.parent(at: 1))
		let parent3 = try #require(newTree.parent(at: 3))
		#expect(
			try TagSlot.commitment(to: framed.nodes[0].encryptionKey, group.provider)
				== parent1.encryptionKey)
		#expect(
			try TagSlot.commitment(to: framed.nodes[1].encryptionKey, group.provider)
				== parent3.encryptionKey)
	}
}
