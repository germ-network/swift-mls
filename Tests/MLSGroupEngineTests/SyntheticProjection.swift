import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSGroupEngine
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes

/// A key slot no profile uses, so the engine is exercised over a tree type
/// no profile instantiates. Its tag is the key's bytes, so a leaf's key is
/// recoverable from its slot.
struct TagSlot: MLS.TreeKEM.NodeKeySlot {
	let tag: Data

	init(_ tag: Data) { self.tag = tag }

	static func commitment(
		to key: MLS.HpkePublicKey, _ provider: any MLS.CipherSuiteProvider
	) throws -> TagSlot {
		TagSlot(key.data)
	}

	func encode(to writer: inout MLS.Writer) throws { try writer.writeOpaque(tag) }

	init(from reader: inout MLS.Reader) throws { tag = Data(try reader.readOpaque()) }
}

/// A leaf that carries its own view and the placement its signature binds:
/// `verifyLeaf` passes only for exactly that group and leaf. Its record
/// encodes the credential with the shared codec, so a non-canonical
/// credential does not survive a record round trip.
struct SyntheticLeaf {
	var view: MLS.GroupEngine.LeafView<TagSlot>
	var signedGroupID: Data
	var signedLeafIndex: MLS.LeafIndex
	var keyResolved = true
}

/// `validateKeyPackage` checks the package's own signature flag, then runs
/// the engine's leaf policy for a KeyPackage with the roster and time it was
/// given, so what the engine forwards is observable.
struct SyntheticKeyPackage {
	var leaf: SyntheticLeaf
	var signatureVerifies = true
}

/// Proposals in a profile that is not RFC 9420, including two non-default
/// types that edit the tree.
enum SyntheticProposal {
	case add(SyntheticKeyPackage)
	case update(SyntheticLeaf)
	case remove(MLS.LeafIndex)
	case preSharedKey(MLS.PreSharedKeyIdentifier)
	case groupContextExtensions([MLS.Extension])
	case reInit
	case externalInit
	case opaque(MLS.ProposalType, body: Data = Data())
	/// Maps to an add: applied in the add pass, judged as a non-default type.
	case leafAdd(SyntheticKeyPackage)
	/// Maps to an update of the sender's leaf.
	case leafReplace(SyntheticLeaf)

	static let leafAddType = MLS.ProposalType(rawValue: 0xF0A1)
	static let leafReplaceType = MLS.ProposalType(rawValue: 0xF0A2)
}

enum SyntheticError: Error, Equatable {
	case badLeafSignature
	case badKeyPackageSignature
}

enum SyntheticProjection: MLS.GroupEngine.GroupProjection {
	typealias Proposal = SyntheticProposal
	typealias Leaf = SyntheticLeaf
	typealias KeyPackage = SyntheticKeyPackage
	typealias Slot = TagSlot

	/// Read by `pathEncryptionContext`: tests choose a context for the
	/// construct and validate calls they run inside `withValue`.
	@TaskLocal static var context = MLS.GroupEngine.PathEncryptionContext.rfc9420

	static var pathEncryptionContext: MLS.GroupEngine.PathEncryptionContext { context }

	static func kind(of proposal: SyntheticProposal)
		-> MLS.GroupEngine.ProposalKind<SyntheticLeaf, SyntheticKeyPackage>
	{
		switch proposal {
		case .add(let keyPackage), .leafAdd(let keyPackage):
			.add(keyPackage, leaf: keyPackage.leaf)
		case .update(let leaf), .leafReplace(let leaf): .update(leaf)
		case .remove(let leaf): .remove(leaf)
		case .preSharedKey(let id): .preSharedKey(id)
		case .groupContextExtensions(let extensions): .groupContextExtensions(extensions)
		case .reInit: .reInit
		case .externalInit: .externalInit
		case .opaque(_, let body): .custom(body: body)
		}
	}

	static func proposalType(of proposal: SyntheticProposal) -> MLS.ProposalType {
		switch proposal {
		case .add: MLS.ProposalType(.add)
		case .update: MLS.ProposalType(.update)
		case .remove: MLS.ProposalType(.remove)
		case .preSharedKey: MLS.ProposalType(.preSharedKey)
		case .groupContextExtensions: MLS.ProposalType(.groupContextExtensions)
		case .reInit: MLS.ProposalType(.reInit)
		case .externalInit: MLS.ProposalType(.externalInit)
		case .opaque(let type, _): type
		case .leafAdd: SyntheticProposal.leafAddType
		case .leafReplace: SyntheticProposal.leafReplaceType
		}
	}

	static func storage(for leaf: SyntheticLeaf) throws -> (
		record: MLS.TreeKEM.LeafRecord<TagSlot>, view: MLS.GroupEngine.LeafView<TagSlot>
	) {
		let r = try encodeRecord(leaf)
		return (r, try decodeView(r))
	}

	static func encodeRecord(_ leaf: SyntheticLeaf) throws -> MLS.TreeKEM.LeafRecord<TagSlot> {
		let view = leaf.view
		var writer = MLS.Writer()
		try writer.encode(view.encryptionKey)
		try writer.encode(view.signatureKey)
		try writer.encode(view.credential)
		try writer.encode(view.capabilities)
		try writer.encode(view.source)
		try writer.encodeVector(view.extensions)
		let parentHash: Data? =
			if case .commit(let hash) = view.source { hash } else { nil }
		return MLS.TreeKEM.LeafRecord(
			encryptionKey: view.encryptionKey, parentHash: parentHash,
			encoded: writer.data)
	}

	static func view(of leaf: SyntheticLeaf) -> MLS.GroupEngine.LeafView<TagSlot> {
		leaf.view
	}

	static func decodeView(_ record: MLS.TreeKEM.LeafRecord<TagSlot>) throws
		-> MLS.GroupEngine.LeafView<TagSlot>
	{
		var reader = MLS.Reader(record.encoded)
		let view = MLS.GroupEngine.LeafView(
			encryptionKey: try reader.decode(TagSlot.self),
			signatureKey: try reader.decode(MLS.SignaturePublicKey.self),
			credential: try reader.decode(MLS.Credential.self),
			capabilities: try reader.decode(MLS.Capabilities.self),
			source: try reader.decode(MLS.LeafNodeSource.self),
			extensions: try reader.decodeVector(MLS.Extension.self))
		try reader.finish()
		return view
	}

	static func verifyLeaf(
		_ leaf: SyntheticLeaf, groupID: Data, leafIndex: MLS.LeafIndex,
		provider: any MLS.CipherSuiteProvider
	) throws {
		guard leaf.signedGroupID == groupID, leaf.signedLeafIndex == leafIndex else {
			throw SyntheticError.badLeafSignature
		}
	}

	static func encryptionKey(of leaf: SyntheticLeaf) -> MLS.HpkePublicKey? {
		leaf.keyResolved ? MLS.HpkePublicKey(leaf.view.encryptionKey.tag) : nil
	}

	static func validateKeyPackage(
		_ keyPackage: SyntheticKeyPackage, groupContext: MLS.GroupContext,
		roster: MLS.GroupEngine.LeafPolicyRoster, currentTime: UInt64?,
		provider: any MLS.CipherSuiteProvider
	) throws {
		guard keyPackage.signatureVerifies else {
			throw SyntheticError.badKeyPackageSignature
		}
		try MLS.GroupEngine.validateLeafPolicy(
			keyPackage.leaf.view, in: .keyPackage, roster: roster,
			currentTime: currentTime, maxTotalLifetime: nil)
	}
}

private let ownCredential = MLS.CredentialType(.basic)

/// A view whose capabilities list the basic credential and no extensions or
/// proposals, so each test adds only what it exercises.
func syntheticView(
	key: String = "enc", sigKey: String? = nil,
	credential: MLS.Credential = .basic(identity: Data("id".utf8)),
	credentials: [MLS.CredentialType] = [ownCredential],
	extensions: [MLS.Extension] = [], capabilityExtensions: [MLS.ExtensionType] = [],
	capabilityProposals: [MLS.ProposalType] = [],
	source: MLS.LeafNodeSource = .keyPackage(MLS.Lifetime(notBefore: 0, notAfter: .max))
) -> MLS.GroupEngine.LeafView<TagSlot> {
	MLS.GroupEngine.LeafView(
		encryptionKey: TagSlot(Data(key.utf8)),
		signatureKey: MLS.SignaturePublicKey(Data("sig-\(sigKey ?? key)".utf8)),
		credential: credential,
		capabilities: MLS.Capabilities(
			versions: [.mls10], cipherSuites: [.curve25519Aes128],
			extensions: capabilityExtensions, proposals: capabilityProposals,
			credentials: credentials),
		source: source, extensions: extensions)
}

func syntheticRoster(
	requirements: MLS.RequiredCapabilities? = nil,
	credentialTypes: Set<MLS.CredentialType> = [],
	capabilities: [MLS.Capabilities] = []
) -> MLS.GroupEngine.LeafPolicyRoster {
	MLS.GroupEngine.LeafPolicyRoster(
		groupRequirements: requirements, memberCredentialTypes: credentialTypes,
		memberCapabilities: capabilities)
}

let syntheticGroupID = Data("group".utf8)

func syntheticLeaf(
	_ key: String, sigKey: String? = nil, at index: UInt32 = 0,
	credential: MLS.Credential = .basic(identity: Data("id".utf8)),
	capabilityProposals: [MLS.ProposalType] = [],
	capabilityExtensions: [MLS.ExtensionType] = [],
	credentials: [MLS.CredentialType] = [ownCredential],
	source: MLS.LeafNodeSource = .keyPackage(MLS.Lifetime(notBefore: 0, notAfter: .max)),
	signedGroupID: Data = syntheticGroupID, signedLeafIndex: UInt32? = nil,
	keyResolved: Bool = true
) -> SyntheticLeaf {
	SyntheticLeaf(
		view: syntheticView(
			key: key, sigKey: sigKey, credential: credential, credentials: credentials,
			capabilityExtensions: capabilityExtensions,
			capabilityProposals: capabilityProposals, source: source),
		signedGroupID: signedGroupID,
		signedLeafIndex: MLS.LeafIndex(value: signedLeafIndex ?? index),
		keyResolved: keyResolved)
}

func syntheticKeyPackage(_ leaf: SyntheticLeaf) -> SyntheticKeyPackage {
	SyntheticKeyPackage(leaf: leaf)
}

/// A tree holding `leaves` in order, with a nil entry left blank.
func syntheticTree(_ leaves: [SyntheticLeaf?]) throws -> MLS.TreeKEM.RatchetTree<TagSlot> {
	var tree = MLS.TreeKEM.RatchetTree(
		singleLeaf: try SyntheticProjection.encodeRecord(leaves[0]!))
	for leaf in leaves.dropFirst() {
		_ = try tree.insertLeaf(
			try SyntheticProjection.encodeRecord(leaf ?? syntheticLeaf("tmp")))
	}
	for (index, leaf) in leaves.enumerated() where leaf == nil {
		try tree.setLeaf(MLS.LeafIndex(value: UInt32(index)), to: nil)
	}
	return tree
}

func syntheticMembers(
	of tree: MLS.TreeKEM.RatchetTree<TagSlot>
) throws -> [MLS.LeafIndex: MLS.GroupEngine.LeafView<TagSlot>] {
	var members: [MLS.LeafIndex: MLS.GroupEngine.LeafView<TagSlot>] = [:]
	for (index, record) in tree.nonBlankLeaves() {
		members[index] = try SyntheticProjection.decodeView(record)
	}
	return members
}

/// Forwards every operation to `inner` except `validateHpkePublicKey`, which
/// records each validated key in order and rejects only `rejectedKeys` so
/// synthetic-key tests run without real X25519 points. Each instance is local
/// to synchronous test calls, so `validatedKeys` needs no locking.
final class SpyKeyProvider: MLS.CipherSuiteProvider, @unchecked Sendable {
	let inner: any MLS.CipherSuiteProvider
	let rejectedKeys: Set<MLS.HpkePublicKey>
	private(set) var validatedKeys: [MLS.HpkePublicKey] = []

	init(
		_ inner: any MLS.CipherSuiteProvider = SwiftCryptoProvider().cipherSuiteProvider(
			for: .curve25519Aes128)!,
		rejectedKeys: Set<MLS.HpkePublicKey> = []
	) {
		self.inner = inner
		self.rejectedKeys = rejectedKeys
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
		if rejectedKeys.contains(key) {
			throw MLS.CryptoError.invalidPublicKey
		}
	}
}
