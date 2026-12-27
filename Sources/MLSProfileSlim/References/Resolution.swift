import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSGroupEngine
import MLSTreeMath
import MLSVocabulary

extension MLS.Slim {
	/// A reference by kind and value: identifies a reference within one
	/// resolution, whose cipher suite is fixed.
	public struct ReferenceID: Hashable, Sendable {
		/// The kind of object the reference names.
		public let kind: ReferenceKind
		/// The reference's hash bytes.
		public let value: Data

		/// Creates the identity of `ref`.
		public init<Object>(_ ref: Ref<Object>) {
			kind = Object.referenceKind
			value = ref.value
		}
	}

	struct UnresolvedProposalList: Error {
		let objects: Set<ReferenceID>
		let proposals: Set<MLS.HashReference>
	}

	/// The references a structure needs that no candidate has been supplied
	/// for yet (-01 §6 step 3). Not a validation failure: the caller may
	/// fetch the objects, add them to the resolver and try again, or drop
	/// the message. Lists every missing reference at once, so one fetch
	/// round can supply them all.
	public struct UnresolvedReferences: Error, Sendable, Equatable {
		/// Every required reference with no candidate yet.
		public let missing: Set<ReferenceID>

		/// Creates an error naming `missing` as unresolved.
		public init(missing: Set<ReferenceID>) {
			self.missing = missing
		}
	}

	/// A ``LeafNode`` with the objects its references name. The HPKE key is
	/// optional: -01 §8.1, §9.5 and §10.1 let a client go without keys it
	/// does not need yet. The signature key, credential and signature are
	/// required, because every leaf the engine admits, including every leaf
	/// of a joined tree, is authenticated and judged under RFC 9420 §7.3.
	/// -01 §10.1 lets a delivery service send a joiner only the credentials
	/// it "needs immediately"; this package reads that as every member's,
	/// which is this package's reading, not the draft's.
	package struct ResolvedLeafNode: Sendable {
		/// The wire leaf.
		package let leafNode: LeafNode
		/// The object `leafNode.signatureKeyRef` names.
		package let signatureKey: MLS.SignaturePublicKey
		/// The object `leafNode.credentialRef` names.
		package let credential: MLS.Credential
		/// The object `leafNode.signatureRef` names: the leaf's own
		/// signature, or its batch's for a `key_package` leaf.
		package let signature: Signature
		/// The object `leafNode.encryptionKeyRef` names, if supplied.
		package let encryptionKey: MLS.HpkePublicKey?
		/// How ``MLS/Slim/EngineProjection`` authenticates this leaf.
		package let authentication: LeafAuthentication

		/// Creates `leaf` with the objects its references name in `resolver`.
		/// Throws ``UnresolvedReferences`` naming every required reference
		/// with no candidate yet, or ``InvalidReference`` for a reference no
		/// object can match.
		package init(
			resolving leaf: LeafNode, from resolver: LargeObjectResolver,
			using provider: any MLS.CipherSuiteProvider,
			authentication: LeafAuthentication = .standard
		) throws {
			var references = ReferenceCollector(resolver: resolver, provider: provider)
			let found = references.fields(of: leaf)
			let fields = try references.finish(found)
			self.init(leafNode: leaf, fields: fields, authentication: authentication)
		}

		fileprivate init(
			leafNode: LeafNode, fields: ReferenceCollector.LeafFields,
			authentication: LeafAuthentication
		) {
			self.leafNode = leafNode
			signatureKey = fields.signatureKey
			credential = fields.credential
			signature = fields.signature
			encryptionKey = fields.encryptionKey
			self.authentication = authentication
		}

		/// The fields RFC 9420 §7.3 policy and the engine's roster read.
		package var view: MLS.GroupEngine.LeafView<HPKEPublicKeyRef> {
			MLS.GroupEngine.LeafView(
				encryptionKey: leafNode.encryptionKeyRef,
				signatureKey: signatureKey,
				credential: credential, capabilities: leafNode.capabilities,
				source: leafNode.source, extensions: leafNode.extensions)
		}
	}

	/// A ``KeyPackage`` with the objects its references name. The init key
	/// is optional: only a committer encrypting a Welcome to it needs it.
	package struct ResolvedKeyPackage: Sendable {
		/// The wire KeyPackage.
		package let keyPackage: KeyPackage
		/// The KeyPackage's leaf, resolved.
		package let leaf: ResolvedLeafNode
		/// The object `keyPackage.outerKeyPackage.initKeyRef` names, if
		/// supplied.
		package let initKey: MLS.HpkePublicKey?

		/// Creates `keyPackage` with the objects its references name in
		/// `resolver`, after checking every -01 §7/§7.1/§7.2 rule that needs
		/// no resolved object. The init key is resolved only if supplied. So a
		/// package that is invalid on its face throws its validation error,
		/// never ``UnresolvedReferences``: nobody fetches objects for it. The
		/// checks: MLS 1.0 and `provider`'s cipher suite (-01 §4 computes a
		/// package's references under its own suite), a `key_package` leaf
		/// source, init key reference distinct from the leaf's, exactly one
		/// ``OuterKeyPackageHash`` matching the outer package, and a Merkle
		/// proof that reconstructs a root. Then throws as
		/// ``ResolvedLeafNode/init(resolving:from:using:authentication:)``.
		/// RFC 9420 §7.3 leaf policy and the batch signature need resolved
		/// objects, so ``validate(groupContext:roster:currentTime:using:)``
		/// checks them.
		package init(
			resolving keyPackage: KeyPackage, from resolver: LargeObjectResolver,
			using provider: any MLS.CipherSuiteProvider
		) throws {
			try keyPackage.validateStructure(using: provider)
			var references = ReferenceCollector(resolver: resolver, provider: provider)
			let leafFields = references.fields(of: keyPackage.leafNode)
			let initKey = references.optional(keyPackage.outerKeyPackage.initKeyRef)
			let fields = try references.finish(leafFields)
			self.keyPackage = keyPackage
			leaf = ResolvedLeafNode(
				leafNode: keyPackage.leafNode, fields: fields,
				authentication: .standard)
			self.initKey = initKey
		}
	}

	/// A ``Proposal`` with its leaf or KeyPackage resolved, plus the custom
	/// proposal types a ``CustomProposalClassifier`` recognized.
	package enum ResolvedProposal: Sendable {
		case add(ResolvedKeyPackage)
		case update(ResolvedLeafNode)
		case remove(MLS.LeafIndex)
		case preSharedKey(MLS.PreSharedKeyIdentifier)
		case reInit(MLS.ReInitProposal)
		case externalInit(MLS.ExternalInitProposal)
		case groupContextExtensions([MLS.Extension])
		case appDataUpdate(MLS.Extensions.AppDataUpdate)
		/// A custom type applied to the tree as an add.
		case customAdd(MLS.ProposalType, ResolvedKeyPackage)
		/// A custom type applied to the tree as an update of its sender's leaf.
		case customUpdate(MLS.ProposalType, ResolvedLeafNode)
		/// A custom type the engine neither validates nor applies.
		case custom(MLS.ProposalType, body: Data)

		/// Resolves `proposal`'s leaf or KeyPackage, if it carries one; a
		/// custom proposal is classified by `classifier` first.
		package init(
			resolving proposal: Proposal, from resolver: LargeObjectResolver,
			using provider: any MLS.CipherSuiteProvider,
			classifier: CustomProposalClassifier = .opaque,
			authentication: LeafAuthentication = .standard
		) throws {
			switch proposal {
			case .add(let keyPackage):
				self = .add(
					try ResolvedKeyPackage(
						resolving: keyPackage, from: resolver,
						using: provider))
			case .update(let leaf):
				self = .update(
					try ResolvedLeafNode(
						resolving: leaf, from: resolver, using: provider,
						authentication: authentication))
			case .remove(let index): self = .remove(index)
			case .preSharedKey(let id): self = .preSharedKey(id)
			case .reInit(let reInit): self = .reInit(reInit)
			case .externalInit(let externalInit): self = .externalInit(externalInit)
			case .groupContextExtensions(let extensions):
				self = .groupContextExtensions(extensions)
			case .appDataUpdate(let update): self = .appDataUpdate(update)
			case .custom(let type, let body):
				try self.init(
					resolvingCustom: type, body: body, from: resolver,
					using: provider,
					classifier: classifier, authentication: authentication)
			}
		}

		/// Classifies a custom proposal of `type` with `classifier`, then
		/// resolves the KeyPackage or leaf it carries. Throws
		/// `MLS.GroupError.customProposalUsesDefaultType` for a type in
		/// `MLS.defaultProposalTypes`: a classifier may not reshape a default
		/// proposal.
		package init(
			resolvingCustom type: MLS.ProposalType, body: Data,
			from resolver: LargeObjectResolver,
			using provider: any MLS.CipherSuiteProvider,
			classifier: CustomProposalClassifier,
			authentication: LeafAuthentication = .standard
		) throws {
			guard !MLS.defaultProposalTypes.contains(type) else {
				throw MLS.GroupError.customProposalUsesDefaultType(type)
			}
			switch try classifier.classify(type, body) {
			case .add(let keyPackage):
				self = .customAdd(
					type,
					try ResolvedKeyPackage(
						resolving: keyPackage, from: resolver,
						using: provider))
			case .update(let leaf):
				self = .customUpdate(
					type,
					try ResolvedLeafNode(
						resolving: leaf, from: resolver, using: provider,
						authentication: authentication))
			case nil:
				self = .custom(type, body: body)
			}
		}
	}

	/// How an `update` or `commit` leaf's own signature is checked.
	/// ``standard`` is -01 §5.1's: the leaf signature over its
	/// ``LeafNodeTBS`` at its placement. A consumer may replace it, for
	/// example to accept a leaf signed for another group. A `key_package`
	/// leaf is always checked by its Merkle proof and batch signature, which
	/// -01 §5.1 says validation "MUST verify"; a replacement never applies
	/// to it.
	package struct LeafAuthentication: Sendable {
		package typealias Verify =
			@Sendable (
				ResolvedLeafNode, LeafNode.Placement, any MLS.CipherSuiteProvider
			) throws -> Void

		package let verify: Verify

		package init(_ verify: @escaping Verify) {
			self.verify = verify
		}

		package static let standard = LeafAuthentication { leaf, placement, provider in
			try leaf.verifyLeafSignature(at: placement, using: provider)
		}
	}

	/// The shape of a custom proposal that edits the tree, with the object
	/// its body carries.
	package enum CustomProposalShape: Sendable {
		case add(KeyPackage)
		case update(LeafNode)
	}

	/// Recognizes custom proposal types that edit the tree as an add or an
	/// update, so the engine applies them under that shape's rules. Returns
	/// nil for a type it leaves opaque.
	package struct CustomProposalClassifier: Sendable {
		package typealias Classify =
			@Sendable (MLS.ProposalType, Data) throws
			-> CustomProposalShape?

		package let classify: Classify

		package init(_ classify: @escaping Classify) {
			self.classify = classify
		}

		/// Leaves every custom type opaque.
		package static let opaque = CustomProposalClassifier { _, _ in nil }
	}
}

/// Looks up a structure's references, remembering what is missing so one
/// pass reports every missing reference, and what is invalid so it outranks
/// them: a reference no object can match is not worth fetching for.
private struct ReferenceCollector {
	struct LeafFields {
		var signatureKey: MLS.SignaturePublicKey
		var credential: MLS.Credential
		var signature: MLS.Slim.Signature
		var encryptionKey: MLS.HpkePublicKey?
	}

	let resolver: MLS.Slim.LargeObjectResolver
	let provider: any MLS.CipherSuiteProvider
	private var missing: Set<MLS.Slim.ReferenceID> = []
	private var invalid: MLS.Slim.InvalidReference?

	init(resolver: MLS.Slim.LargeObjectResolver, provider: any MLS.CipherSuiteProvider) {
		self.resolver = resolver
		self.provider = provider
	}

	mutating func required<Object>(_ ref: MLS.Slim.Ref<Object>) -> Object? {
		switch resolver.resolve(ref, using: provider) {
		case .resolved(let object): return object
		case .unresolved: missing.insert(MLS.Slim.ReferenceID(ref))
		case .invalid(let error): invalid = invalid ?? error
		}
		return nil
	}

	/// A reference whose object is not needed yet: unresolved is nil, but a
	/// wrong-length reference is still invalid.
	mutating func optional<Object>(_ ref: MLS.Slim.Ref<Object>) -> Object? {
		switch resolver.resolve(ref, using: provider) {
		case .resolved(let object): return object
		case .unresolved: break
		case .invalid(let error): invalid = invalid ?? error
		}
		return nil
	}

	mutating func fields(of leaf: MLS.Slim.LeafNode) -> LeafFields? {
		let signatureKey = required(leaf.signatureKeyRef)
		let credential = required(leaf.credentialRef)
		let signature = required(leaf.signatureRef)
		let encryptionKey = optional(leaf.encryptionKeyRef)
		guard let signatureKey, let credential, let signature else { return nil }
		return LeafFields(
			signatureKey: signatureKey, credential: credential, signature: signature,
			encryptionKey: encryptionKey)
	}

	/// `value` when every lookup resolved or was optional; else the invalid
	/// reference, then the missing ones.
	func finish<Value>(_ value: Value?) throws -> Value {
		if let invalid { throw invalid }
		if !missing.isEmpty { throw MLS.Slim.UnresolvedReferences(missing: missing) }
		guard let value else {
			preconditionFailure("a required lookup recorded no failure")
		}
		return value
	}
}

extension MLS.Slim.ResolvedProposal {
	/// The leaf this proposal places in the tree, if it places one.
	var leaf: MLS.Slim.ResolvedLeafNode? {
		switch self {
		case .add(let keyPackage), .customAdd(_, let keyPackage): keyPackage.leaf
		case .update(let leaf), .customUpdate(_, let leaf): leaf
		default: nil
		}
	}
}

extension MLS.Slim.ResolvedLeafNode {
	var keyEntry: (MLS.Slim.HPKEPublicKeyRef, MLS.HpkePublicKey)? {
		encryptionKey.map { (leafNode.encryptionKeyRef, $0) }
	}

	var signatureEntry: (MLS.Slim.SignatureRef, MLS.Slim.Signature) {
		(leafNode.signatureRef, signature)
	}
}
