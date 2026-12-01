import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSKeySchedule
import MLSTreeKEM
import SecretBytes
import Testing

@testable import MLSProfileRFC9420

/// A `CipherSuiteProvider` wrapper that forwards every operation to `inner`
/// except `validateHpkePublicKey`, which is a no-op. Lets send-side fixtures
/// build genuine commits carrying an invalid key so receive-side validation
/// can be tested against real wire messages.
private struct PermissiveKeyProvider: MLS.CipherSuiteProvider {
	let inner: any MLS.CipherSuiteProvider

	init(_ inner: any MLS.CipherSuiteProvider) {
		self.inner = inner
	}

	var cipherSuite: MLS.CipherSuite { inner.cipherSuite }
	var hashSize: Int { inner.hashSize }
	var aeadKeySize: Int { inner.aeadKeySize }
	var aeadNonceSize: Int { inner.aeadNonceSize }
	var hpkeSecretKeySize: Int? { inner.hpkeSecretKeySize }

	func randomBytes(_ count: Int) -> Data { inner.randomBytes(count) }
	func hash(_ data: Data) throws -> Data { try inner.hash(data) }
	func kdfExtract(salt: some ContiguousBytes, ikm: some ContiguousBytes) throws -> Data {
		try inner.kdfExtract(salt: salt, ikm: ikm)
	}
	func kdfExpand(prk: some ContiguousBytes, info: Data, length: Int) throws -> Data {
		try inner.kdfExpand(prk: prk, info: info, length: length)
	}
	func kdfExtractSecret(salt: some ContiguousBytes, ikm: some ContiguousBytes) throws
		-> SecretBytes
	{
		try inner.kdfExtractSecret(salt: salt, ikm: ikm)
	}
	func kdfExpandSecret(prk: some ContiguousBytes, info: Data, length: Int) throws
		-> SecretBytes
	{
		try inner.kdfExpandSecret(prk: prk, info: info, length: length)
	}
	func sign(privateKey: MLS.SignatureSecretKey, content: Data) throws -> Data {
		try inner.sign(privateKey: privateKey, content: content)
	}
	func verify(publicKey: MLS.SignaturePublicKey, content: Data, signature: Data) throws
		-> Bool
	{
		try inner.verify(publicKey: publicKey, content: content, signature: signature)
	}
	func aeadSeal(key: Data, nonce: Data, aad: Data?, plaintext: Data) throws -> Data {
		try inner.aeadSeal(key: key, nonce: nonce, aad: aad, plaintext: plaintext)
	}
	func aeadOpen(key: Data, nonce: Data, aad: Data?, ciphertext: Data) throws -> Data {
		try inner.aeadOpen(key: key, nonce: nonce, aad: aad, ciphertext: ciphertext)
	}
	func hpkeGenerateKeyPair() throws -> (MLS.HpkeSecretKey, MLS.HpkePublicKey) {
		try inner.hpkeGenerateKeyPair()
	}
	func hpkeSeal(publicKey: MLS.HpkePublicKey, info: Data, aad: Data?, plaintext: Data) throws
		-> (
			enc: Data, ciphertext: Data
		)
	{
		try inner.hpkeSeal(publicKey: publicKey, info: info, aad: aad, plaintext: plaintext)
	}
	func hpkeOpen(
		enc: Data, secretKey: MLS.HpkeSecretKey, info: Data, aad: Data?, ciphertext: Data
	) throws -> Data {
		try inner.hpkeOpen(
			enc: enc, secretKey: secretKey, info: info, aad: aad, ciphertext: ciphertext
		)
	}
	func hpkeDeriveKeyPair(ikm: some ContiguousBytes) throws -> (
		MLS.HpkeSecretKey, MLS.HpkePublicKey
	) {
		try inner.hpkeDeriveKeyPair(ikm: ikm)
	}
	func validateHpkePublicKey(_ key: MLS.HpkePublicKey) throws {}
}

/// A `CipherSuiteProvider` wrapper that forwards every operation to `inner`
/// and records every key passed to `validateHpkePublicKey`.
private final class CountingKeyProvider: MLS.CipherSuiteProvider, @unchecked Sendable {
	let inner: any MLS.CipherSuiteProvider
	private(set) var validatedKeys: [MLS.HpkePublicKey] = []

	init(_ inner: any MLS.CipherSuiteProvider) {
		self.inner = inner
	}

	var cipherSuite: MLS.CipherSuite { inner.cipherSuite }
	var hashSize: Int { inner.hashSize }
	var aeadKeySize: Int { inner.aeadKeySize }
	var aeadNonceSize: Int { inner.aeadNonceSize }
	var hpkeSecretKeySize: Int? { inner.hpkeSecretKeySize }

	func randomBytes(_ count: Int) -> Data { inner.randomBytes(count) }
	func hash(_ data: Data) throws -> Data { try inner.hash(data) }
	func kdfExtract(salt: some ContiguousBytes, ikm: some ContiguousBytes) throws -> Data {
		try inner.kdfExtract(salt: salt, ikm: ikm)
	}
	func kdfExpand(prk: some ContiguousBytes, info: Data, length: Int) throws -> Data {
		try inner.kdfExpand(prk: prk, info: info, length: length)
	}
	func kdfExtractSecret(salt: some ContiguousBytes, ikm: some ContiguousBytes) throws
		-> SecretBytes
	{
		try inner.kdfExtractSecret(salt: salt, ikm: ikm)
	}
	func kdfExpandSecret(
		prk: some ContiguousBytes, info: Data, length: Int
	) throws -> SecretBytes {
		try inner.kdfExpandSecret(prk: prk, info: info, length: length)
	}
	func sign(privateKey: MLS.SignatureSecretKey, content: Data) throws -> Data {
		try inner.sign(privateKey: privateKey, content: content)
	}
	func verify(
		publicKey: MLS.SignaturePublicKey, content: Data, signature: Data
	) throws -> Bool {
		try inner.verify(publicKey: publicKey, content: content, signature: signature)
	}
	func aeadSeal(key: Data, nonce: Data, aad: Data?, plaintext: Data) throws -> Data {
		try inner.aeadSeal(key: key, nonce: nonce, aad: aad, plaintext: plaintext)
	}
	func aeadOpen(key: Data, nonce: Data, aad: Data?, ciphertext: Data) throws -> Data {
		try inner.aeadOpen(key: key, nonce: nonce, aad: aad, ciphertext: ciphertext)
	}
	func hpkeGenerateKeyPair() throws -> (MLS.HpkeSecretKey, MLS.HpkePublicKey) {
		try inner.hpkeGenerateKeyPair()
	}
	func hpkeSeal(
		publicKey: MLS.HpkePublicKey, info: Data, aad: Data?, plaintext: Data
	) throws -> (enc: Data, ciphertext: Data) {
		try inner.hpkeSeal(publicKey: publicKey, info: info, aad: aad, plaintext: plaintext)
	}
	func hpkeOpen(
		enc: Data, secretKey: MLS.HpkeSecretKey, info: Data, aad: Data?, ciphertext: Data
	) throws -> Data {
		try inner.hpkeOpen(
			enc: enc, secretKey: secretKey, info: info, aad: aad, ciphertext: ciphertext
		)
	}
	func hpkeDeriveKeyPair(
		ikm: some ContiguousBytes
	) throws -> (MLS.HpkeSecretKey, MLS.HpkePublicKey) {
		try inner.hpkeDeriveKeyPair(ikm: ikm)
	}
	func validateHpkePublicKey(_ key: MLS.HpkePublicKey) throws {
		validatedKeys.append(key)
		try inner.validateHpkePublicKey(key)
	}
}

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
		do {
			try body()
			Issue.record(
				"expected MLS.CryptoError.invalidPublicKey, got no error",
				sourceLocation: sourceLocation)
		} catch MLS.CryptoError.invalidPublicKey {
			// expected
		} catch {
			Issue.record(
				"expected MLS.CryptoError.invalidPublicKey, got \(error)",
				sourceLocation: sourceLocation)
		}
	}

	// MARK: KeyPackage (Add)

	@Test("receiving an Add whose KeyPackage init_key is invalid is rejected")
	func receivingRejectsAddWithInvalidInitKey() throws {
		let pair = try ProposalValidationTests.pair()
		let carol = try CommitKeyUniquenessTests.member("carol", initKey: Self.invalidKey)
		let commit = try ProposalValidationTests.craftedCommit(
			group: pair.groupA, signingKey: pair.alice.signingKey,
			proposals: [.proposal(.add(carol.keyPackage))])
		Self.expectInvalidPublicKey {
			_ = try pair.groupB.processing(
				Self.provider, commit: commit, proposals: .init(), psk: { _ in nil }
			)
		}
	}

	@Test("receiving an Add whose KeyPackage leaf encryption_key is invalid is rejected")
	func receivingRejectsAddWithInvalidLeafKey() throws {
		let pair = try ProposalValidationTests.pair()
		let carol = try CommitKeyUniquenessTests.member(
			"carol", encryptionKey: Self.invalidKey)
		let sent = try pair.groupA.committing(
			PermissiveKeyProvider(Self.provider),
			proposals: [.proposal(.add(carol.keyPackage))],
			signingKey: pair.alice.signingKey,
			randomness: .generate(Self.provider),
			lifetimeCheck: .unchecked,
			includePath: false,
			framing: .publicMessage)
		guard case .publicMessage(let commit) = sent.output.message else {
			Issue.record("expected publicMessage")
			return
		}
		Self.expectInvalidPublicKey {
			_ = try pair.groupB.processing(
				Self.provider, commit: commit, proposals: .init(), psk: { _ in nil }
			)
		}
	}

	@Test("committing an Add whose init_key is invalid is refused before any signature")
	func committingRefusesAddWithInvalidInitKeyBeforeSigning() throws {
		let pair = try ProposalValidationTests.pair()
		let carol = try CommitKeyUniquenessTests.member("carol", initKey: Self.invalidKey)
		let recorder = SignerSeamTests.RoleRecorder(
			provider: Self.provider, key: pair.alice.signingKey)
		Self.expectInvalidPublicKey {
			_ = try pair.groupA.committing(
				Self.provider, proposals: [.proposal(.add(carol.keyPackage))],
				sign: recorder.sign, randomness: .generate(Self.provider),
				lifetimeCheck: .unchecked)
		}
		#expect(recorder.roles.isEmpty)
	}

	@Test("committing an Add whose leaf encryption_key is invalid is refused")
	func committingRefusesAddWithInvalidLeafKey() throws {
		let pair = try ProposalValidationTests.pair()
		let carol = try CommitKeyUniquenessTests.member(
			"carol", encryptionKey: Self.invalidKey)
		let recorder = SignerSeamTests.RoleRecorder(
			provider: Self.provider, key: pair.alice.signingKey)
		Self.expectInvalidPublicKey {
			_ = try pair.groupA.committing(
				Self.provider, proposals: [.proposal(.add(carol.keyPackage))],
				sign: recorder.sign, randomness: .generate(Self.provider),
				lifetimeCheck: .unchecked)
		}
		#expect(recorder.roles.isEmpty)
	}

	/// An order guard: green before the key check exists, and kept green by it.
	@Test("a KeyPackage with a bad signature and an invalid key fails for its signature")
	func keyPackageSignatureCheckedBeforeKeys() throws {
		let pair = try ProposalValidationTests.pair()
		// Distinct invalid keys so `leafNode.encryptionKey != initKey` passes.
		let secondInvalidKey = MLS.HpkePublicKey(Data([1]) + Data(count: 31))
		let carol = try CommitKeyUniquenessTests.member(
			"carol", encryptionKey: Self.invalidKey, initKey: secondInvalidKey)

		// Corrupt outer KeyPackage signature.
		var badOuter = carol.keyPackage
		badOuter.signature[0] ^= 1
		let outerCommit = try ProposalValidationTests.craftedCommit(
			group: pair.groupA, signingKey: pair.alice.signingKey,
			proposals: [.proposal(.add(badOuter))])
		do {
			_ = try pair.groupB.processing(
				Self.provider, commit: outerCommit, proposals: .init(),
				psk: { _ in nil })
			Issue.record(
				"expected signatureVerificationFailed for bad KeyPackage signature")
		} catch MLS.CryptoError.signatureVerificationFailed {
			// expected
		} catch {
			Issue.record("expected signatureVerificationFailed, got \(error)")
		}

		// Corrupt inner LeafNode signature, with a valid outer KeyPackage signature.
		var badLeaf = carol.keyPackage
		badLeaf.leafNode.signature[0] ^= 1
		badLeaf.signature = try MLS.signWithLabel(
			Self.provider, privateKey: carol.signingKey, label: "KeyPackageTBS",
			content: try badLeaf.toBeSigned())
		let leafCommit = try ProposalValidationTests.craftedCommit(
			group: pair.groupA, signingKey: pair.alice.signingKey,
			proposals: [.proposal(.add(badLeaf))])
		do {
			_ = try pair.groupB.processing(
				Self.provider, commit: leafCommit, proposals: .init(),
				psk: { _ in nil })
			Issue.record(
				"expected signatureVerificationFailed for bad LeafNode signature")
		} catch MLS.CryptoError.signatureVerificationFailed {
			// expected
		} catch {
			Issue.record("expected signatureVerificationFailed, got \(error)")
		}
	}

	// MARK: Update

	private static func pairWithInvalidKeyUpdate() throws -> (
		pair: ProposalValidationTests.Pair, store: MLS.RFC9420.ProposalStore,
		ref: MLS.HashReference
	) {
		let pair = try ProposalValidationTests.pair()
		var leaf = pair.bob.keyPackage.leafNode
		leaf.encryptionKey = Self.invalidKey
		leaf.source = .update
		leaf.signature = try MLS.signWithLabel(
			Self.provider, privateKey: pair.bob.signingKey, label: "LeafNodeTBS",
			content: try leaf.toBeSigned(
				placement: .inGroup(
					groupID: pair.groupB.context.groupID,
					leafIndex: pair.groupB.myLeafIndex)))
		let verified = try ProposalValidationTests.verifiedProposal(
			.update(leaf), framedBy: pair.groupB, signingKey: pair.bob.signingKey)
		var store = MLS.RFC9420.ProposalStore()
		let ref = try store.insert(verified, Self.provider)
		return (pair, store, ref)
	}

	@Test("receiving a commit of an Update whose leaf encryption_key is invalid is rejected")
	func receivingRejectsUpdateWithInvalidKey() throws {
		let (pair, store, ref) = try Self.pairWithInvalidKeyUpdate()
		let commit = try ProposalValidationTests.craftedCommit(
			group: pair.groupA, signingKey: pair.alice.signingKey,
			proposals: [.reference(ref)])
		Self.expectInvalidPublicKey {
			_ = try pair.groupB.processing(
				Self.provider, commit: commit, proposals: store, psk: { _ in nil })
		}
	}

	@Test("committing an Update with an invalid leaf key is refused before any signature")
	func committingRefusesUpdateWithInvalidKeyBeforeSigning() throws {
		let (pair, store, ref) = try Self.pairWithInvalidKeyUpdate()
		let recorder = SignerSeamTests.RoleRecorder(
			provider: Self.provider, key: pair.alice.signingKey)
		Self.expectInvalidPublicKey {
			_ = try pair.groupA.committing(
				Self.provider, proposals: [.reference(ref)], proposalStore: store,
				sign: recorder.sign, randomness: .generate(Self.provider),
				lifetimeCheck: .unchecked)
		}
		#expect(recorder.roles.isEmpty)
	}

	// MARK: UpdatePath, receive

	@Test("receiving a commit whose UpdatePath leaf key is invalid is rejected")
	func receivingRejectsPathWithInvalidLeafKey() throws {
		let pair = try ProposalValidationTests.pair()
		var randomness = try MLS.RFC9420.Group.CommitRandomness.generate(Self.provider)
		randomness.leafEncryptionPublicKey = Self.invalidKey
		let sent = try pair.groupA.committing(
			PermissiveKeyProvider(Self.provider),
			proposals: [],
			signingKey: pair.alice.signingKey,
			randomness: randomness,
			lifetimeCheck: .unchecked,
			framing: .publicMessage)
		guard case .publicMessage(let commit) = sent.output.message else {
			Issue.record("expected publicMessage")
			return
		}
		Self.expectInvalidPublicKey {
			_ = try pair.groupB.processing(
				Self.provider, commit: commit, proposals: .init(), psk: { _ in nil }
			)
		}
	}

	@Test("receiving a commit whose UpdatePath node key is invalid is rejected")
	func receivingRejectsPathWithInvalidNodeKey() throws {
		let provider = Self.provider
		let trio = try ProposalValidationTests.trio()
		let senderIndex = trio.groupA.myLeafIndex
		let (_, validNodeKey) = try provider.hpkeGenerateKeyPair()
		let (_, leafKey) = try provider.hpkeGenerateKeyPair()

		// Alice's direct path in a four-leaf tree is nodes 1 and 3, both with
		// non-empty copath resolutions. Place the invalid key at node 3 with a
		// consistent parent-hash chain so every RFC check through path merge passes.
		var tree = trio.groupA.tree
		try tree.blankDirectPath(of: senderIndex)
		try tree.setParent(
			1,
			to: .init(
				encryptionKey: validNodeKey, parentHash: Data(), unmergedLeaves: [])
		)
		try tree.setParent(
			3,
			to: .init(
				encryptionKey: Self.invalidKey, parentHash: Data(),
				unmergedLeaves: []))
		let parentHash = try tree.parentHashForLeaf(senderIndex, provider)

		var leaf = try MLS.RFC9420.LeafNode(
			mlsEncoded: try #require(trio.groupA.tree.leaf(at: senderIndex)).encoded)
		leaf.encryptionKey = leafKey
		leaf.source = .commit(parentHash: parentHash)
		leaf.signature = try MLS.signWithLabel(
			provider, privateKey: trio.alice.signingKey, label: "LeafNodeTBS",
			content: try leaf.toBeSigned(
				placement: .inGroup(
					groupID: trio.groupA.context.groupID, leafIndex: senderIndex
				)))
		let ciphertext = MLS.HpkeCiphertext(
			kemOutput: Data(repeating: 1, count: 32),
			ciphertext: Data(repeating: 2, count: 32))
		let path = MLS.RFC9420.UpdatePath(
			leafNode: leaf,
			nodes: [
				.init(
					encryptionKey: validNodeKey,
					encryptedPathSecret: [ciphertext]),
				.init(
					encryptionKey: Self.invalidKey,
					encryptedPathSecret: [ciphertext]),
			])

		let message = try ConstructedRejectionTests.craftedCommit(
			.init(alice: trio.alice, groupA: trio.groupA, groupB: trio.groupB),
			proposals: [], path: path)
		Self.expectInvalidPublicKey {
			_ = try trio.groupB.processing(
				provider, commit: message, proposals: .init(), psk: { _ in nil })
		}
	}

	// MARK: UpdatePath, send

	@Test("committing with an invalid CommitRandomness leaf key is refused")
	func committingRefusesInvalidPathLeafKey() throws {
		let pair = try ProposalValidationTests.pair()
		var randomness = try MLS.RFC9420.Group.CommitRandomness.generate(Self.provider)
		randomness.leafEncryptionPublicKey = Self.invalidKey
		Self.expectInvalidPublicKey {
			_ = try pair.groupA.committing(
				Self.provider, proposals: [], signingKey: pair.alice.signingKey,
				randomness: randomness, lifetimeCheck: .unchecked)
		}
	}

	@Test("a refused invalid path leaf key never requests a leaf signature")
	func refusedInvalidPathLeafKeyRequestsNoLeafSignature() throws {
		let pair = try ProposalValidationTests.pair()
		var randomness = try MLS.RFC9420.Group.CommitRandomness.generate(Self.provider)
		randomness.leafEncryptionPublicKey = Self.invalidKey
		let recorder = SignerSeamTests.RoleRecorder(
			provider: Self.provider, key: pair.alice.signingKey)
		Self.expectInvalidPublicKey {
			_ = try pair.groupA.committing(
				Self.provider, proposals: [], sign: recorder.sign,
				randomness: randomness, lifetimeCheck: .unchecked)
		}
		#expect(recorder.roles.isEmpty)
	}

	// MARK: Join

	/// A tree that passes every RFC 9420 join check: parent hashes, leaf
	/// signature, and GroupInfo are re-signed around the invalid parent key,
	/// which the joiner never derives.
	@Test("joining a self-consistent tree with an invalid parent key is rejected")
	func joiningRejectsSelfConsistentTreeWithInvalidParentKey() throws {
		let provider = Self.provider
		let pair = try ProposalValidationTests.pair()
		var groupA = pair.groupA
		// Empty commit populates parent node 1 (between Alice=0 and Bob=1).
		let emptyCommit = try groupA.commit(
			provider, proposals: [], signingKey: pair.alice.signingKey,
			randomness: .generate(provider))
		groupA = emptyCommit.group
		let treeBeforeAdd = groupA.tree

		// Add Carol (leaf 2) pathlessly with an out-of-band tree so node 1
		// stays populated and outside Carol's direct path.
		let carol = try SelfInteropTests.member("carol")
		let sent = try groupA.committing(
			provider, proposals: [.proposal(.add(carol.keyPackage))],
			signingKey: pair.alice.signingKey, randomness: .generate(provider),
			lifetimeCheck: .unchecked, includePath: false,
			includeRatchetTreeExtension: false)
		let welcomeCandidate = sent.output.welcome
		let originalWelcome = try #require(welcomeCandidate)
		let originalExternalTree = try sent.output.pending.encodedRatchetTree()

		// Decode the out-of-band tree, replace parent node 1's key with
		// `invalidKey`, and recompute Alice's parent hash on the 2-leaf
		// subtree node 1 covers so the parent-hash chain stays valid.
		var tree = try MLS.RFC9420.RatchetTree(
			try MLS.RFC9420.decodeRatchetTree(originalExternalTree))
		var badParent = try #require(tree.parent(at: 1))
		badParent.encryptionKey = Self.invalidKey
		try tree.setParent(1, to: badParent)

		var coveredSubtree = treeBeforeAdd
		try coveredSubtree.setParent(1, to: badParent)
		let newParentHash = try coveredSubtree.parentHashForLeaf(
			groupA.myLeafIndex, provider)

		var aliceLeaf = try MLS.RFC9420.LeafNode(
			mlsEncoded: try #require(tree.leaf(at: groupA.myLeafIndex)).encoded)
		aliceLeaf.source = .commit(parentHash: newParentHash)
		aliceLeaf.signature = try MLS.signWithLabel(
			provider, privateKey: pair.alice.signingKey, label: "LeafNodeTBS",
			content: try aliceLeaf.toBeSigned(
				placement: .inGroup(
					groupID: groupA.context.groupID,
					leafIndex: groupA.myLeafIndex)))
		try tree.setLeaf(groupA.myLeafIndex, to: try aliceLeaf.record)

		// Re-sign and re-seal GroupInfo around the updated tree hash and
		// its derived confirmation tag.
		let keyPackageRef = try carol.keyPackage.reference(provider)
		let groupSecrets = try originalWelcome.decryptGroupSecrets(
			provider, keyPackageRef: keyPackageRef, initKey: carol.initSecretKey)
		let pskSecret = try MLS.KeySchedule.pskSecret(provider, psks: [])
		var (groupInfo, _) = try originalWelcome.decryptGroupInfo(
			provider, joinerSecret: groupSecrets.joinerSecret, pskSecret: pskSecret)
		groupInfo.groupContext.treeHash = try tree.treeHash(provider)
		let newEpoch = try MLS.KeySchedule.fromJoinerSecret(
			provider, joinerSecret: groupSecrets.joinerSecret, pskSecret: pskSecret,
			groupContext: try groupInfo.groupContext.mlsEncoded())
		groupInfo.confirmationTag = try MLS.Framing.confirmationTag(
			provider, confirmationKey: newEpoch.confirmationKey,
			confirmedTranscriptHash: groupInfo.groupContext.confirmedTranscriptHash)
		groupInfo.signature = try MLS.signWithLabel(
			provider, privateKey: pair.alice.signingKey, label: "GroupInfoTBS",
			content: try groupInfo.toBeSigned())

		let (welcomeKey, welcomeNonce) = try MLS.KeySchedule.welcomeKeyNonce(
			provider, welcomeSecret: newEpoch.welcomeSecret)
		let resealedGroupInfo = try provider.aeadSeal(
			key: welcomeKey, nonce: welcomeNonce, aad: nil,
			plaintext: try groupInfo.mlsEncoded())
		let (enc, ciphertext) = try MLS.encryptWithLabel(
			provider, publicKey: carol.keyPackage.initKey, label: "Welcome",
			context: resealedGroupInfo, plaintext: try groupSecrets.mlsEncoded())
		var welcome = originalWelcome
		welcome.encryptedGroupInfo = resealedGroupInfo
		welcome.secrets = welcome.secrets.map {
			var entry = $0
			if entry.newMember == keyPackageRef {
				entry.encryptedGroupSecrets = MLS.HpkeCiphertext(
					kemOutput: enc, ciphertext: ciphertext)
			}
			return entry
		}
		let externalTree = try tree.encodedRatchetTree()

		// Confirm every RFC 9420 check passes when key validation is disabled,
		// so the rejection below is strictly from HPKE key validation.
		_ = try MLS.RFC9420.Group.joining(
			PermissiveKeyProvider(provider), welcome: welcome,
			credentials: carol.joinCredentials, externalTree: externalTree,
			psk: { _ in nil })

		Self.expectInvalidPublicKey {
			_ = try MLS.RFC9420.Group.joining(
				provider, welcome: welcome, credentials: carol.joinCredentials,
				externalTree: externalTree, psk: { _ in nil })
		}
	}

	@Test("joining a tree with an invalid leaf encryption_key is rejected")
	func joiningRejectsTreeWithInvalidLeafKey() throws {
		let scenario = try GroupMutationTests.buildScenario()
		var nodes = try scenario.externalNodes
		let leafSlot = try #require(
			nodes.indices.first {
				if case .leaf = nodes[$0] { return true }
				return false
			})
		guard case .leaf(var leaf) = nodes[leafSlot] else {
			Issue.record("expected leaf node")
			return
		}
		leaf.encryptionKey = Self.invalidKey
		nodes[leafSlot] = .leaf(leaf)

		let tree = try MLS.RFC9420.RatchetTree(nodes)
		var groupInfo = scenario.groupInfo
		groupInfo.groupContext.treeHash = try tree.treeHash(scenario.provider)
		let welcome = try GroupMutationTests.reseal(scenario, groupInfo: groupInfo)
		let externalTree = try tree.encodedRatchetTree()

		Self.expectInvalidPublicKey {
			_ = try MLS.RFC9420.Group.joining(
				scenario.provider, welcome: welcome,
				credentials: scenario.credentials,
				externalTree: externalTree, psk: { _ in nil })
		}
	}

	@Test("joining validates each non-blank node's key exactly once")
	func joiningValidatesEachNonBlankNodeKeyOnce() throws {
		let scenario = try GroupMutationTests.buildScenario()
		let nodes = try scenario.externalNodes
		let expectedKeys: [MLS.HpkePublicKey] = nodes.compactMap { node in
			switch node {
			case .leaf(let leaf): leaf.encryptionKey
			case .parent(let parent): parent.encryptionKey
			case nil: nil
			}
		}
		#expect(!expectedKeys.isEmpty)

		let counting = CountingKeyProvider(scenario.provider)
		_ = try MLS.RFC9420.Group.joining(
			counting, welcome: scenario.welcome, credentials: scenario.credentials,
			externalTree: scenario.externalTree, psk: { _ in nil })

		#expect(counting.validatedKeys.count == expectedKeys.count)
		#expect(Set(counting.validatedKeys) == Set(expectedKeys))
	}

	// MARK: Create

	@Test("creating a group from a leaf whose encryption_key is invalid is refused")
	func creatingRefusesLeafWithInvalidKey() throws {
		let alice = try CommitKeyUniquenessTests.member(
			"alice", encryptionKey: Self.invalidKey)
		Self.expectInvalidPublicKey {
			_ = try MLS.RFC9420.Group.create(
				Self.provider,
				groupID: Self.provider.randomBytes(Self.provider.hashSize),
				leafNode: alice.keyPackage.leafNode,
				leafSecretKey: alice.leafSecretKey,
				epochSecret: SecretBytes(randomByteCount: Self.provider.hashSize),
				lifetimeCheck: .unchecked)
		}
	}
}
