import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSGroupEngine
import MLSKeySchedule
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes

extension MLS.Slim {
	/// A SlimMLS group as seen by one local member.
	///
	/// Every commit this group sends carries a framing signature, including a
	/// commit with a path and an unchanged signature key. -01 §9.2 requires
	/// that signature to be absent when the single-signature construction of
	/// §9.4 applies; this package does not implement §9.4, so sending the
	/// signature is a declared deviation from -01 §9.2. A received commit
	/// without a framing signature is rejected
	/// (``WireRuleError/commitSignatureMissing``).
	///
	/// -01 §12 makes a group Slim by the `slim_mls` GroupContext extension but
	/// sets no rule for removing it or for members that lack it. This package
	/// rejects a GroupContextExtensions proposal that drops it and requires
	/// every leaf, the creator's and each added member's, to list it in its
	/// capabilities. That is this package's reading, not the draft's.
	///
	/// Messages go out with a ``LargeObjectCarrier`` holding the objects they
	/// reference, and come in with whatever carrier the Delivery Service
	/// delivered. A receive whose required references cannot be resolved from
	/// that carrier and the group's own objects changes no state and reports
	/// ``UnresolvedReferences``, so the caller can fetch the objects and retry.
	public struct Group: Sendable {
		var core: MLS.GroupEngine.Core<EngineProjection>
		var membership: MLS.Membership
		/// Resolved HPKE public keys for the current tree's slots. A slot with
		/// no entry is a key this member has not been given (-01 §9.5
		/// basic-processing delivery); it is needed only to send a commit with
		/// a path.
		var keys: [HPKEPublicKeyRef: MLS.HpkePublicKey]
		/// How every leaf this group resolves is authenticated. One value per
		/// group, so members' views of a leaf cannot diverge.
		let leafAuthentication: LeafAuthentication
		/// The signatures of the current tree's leaves (leaf signatures and
		/// key_package batch signatures), kept so this member can hand a joiner
		/// every object the tree references (-01 §6 local cache).
		var signatures: [SignatureRef: Signature]
		/// Which custom proposal types edit the tree. One value per group, and
		/// every member must use the same classifier: members that disagree
		/// derive different trees, and the commit fails its confirmation tag.
		let classifier: CustomProposalClassifier
		/// A consumer check on every commit this group receives, run after the
		/// confirmation tag verifies; throwing rejects the commit. One value
		/// per group, so a retried commit runs it too. This member's own
		/// commits are the consumer's own choice and do not run it.
		let postCommitCheck: StateCheck?

		/// Sees a new or joined group's context and tree and rejects it by
		/// throwing.
		package typealias StateCheck =
			@Sendable (MLS.GroupContext, MLS.TreeKEM.RatchetTree<HPKEPublicKeyRef>)
			throws
			-> Void

		public var context: MLS.GroupContext { core.context }
		public var epoch: UInt64 { core.context.epoch }
		public var myLeafIndex: MLS.LeafIndex { membership.leafIndex }
		/// The current members, computed from the tree (O(members)).
		public var roster: [MLS.RosterEntry] {
			core.memberViews.sorted { $0.key.value < $1.key.value }
				.map {
					MLS.RosterEntry(
						leaf: $0.key, presentation: $0.value.presentation)
				}
		}

		/// The encryption-key references a commit with a path from this member
		/// would encrypt to (its copath resolution) whose keys it does not hold.
		/// While this is non-empty such a commit throws
		/// ``UnresolvedReferences``; supply the keys with ``supply(_:using:)``.
		/// Computed from the tree (O(tree)).
		public var unresolvedEncryptionKeys: Set<ReferenceID> {
			var missing: Set<ReferenceID> = []
			for step in MLS.TreeMath.directPath(
				from: 2 * myLeafIndex.value, leafCount: core.tree.leafCount)
			{
				for node in core.tree.resolution(of: step.sibling) {
					if let slot = slot(atNode: node), keys[slot] == nil {
						missing.insert(ReferenceID(slot))
					}
				}
			}
			return missing
		}

		/// RFC 9420 §11: creates a one-member group. `keyPackage` is the
		/// creator's own, from ``KeyPackage/makeBatch(_:signatureKey:credential:sign:using:)``,
		/// with `carrier` holding its objects; `leafSecretKey` is the private
		/// half of its leaf encryption key. Every group carries the `slim_mls`
		/// GroupContext extension (-01 §12) in addition to `extensions`, so the
		/// creator's leaf must list `slim_mls` in its capabilities.
		public static func create(
			_ provider: any MLS.CipherSuiteProvider,
			groupID: Data,
			keyPackage: KeyPackage,
			carrier: LargeObjectCarrier,
			leafSecretKey: MLS.HpkeSecretKey,
			extensions: [MLS.Extension] = [],
			epochSecret: SecretBytes,
			lifetimeCheck: MLS.LifetimeCheck
		) throws -> Group {
			try create(
				provider, groupID: groupID, keyPackage: keyPackage,
				carrier: carrier, leafSecretKey: leafSecretKey,
				extensions: extensions, epochSecret: epochSecret,
				lifetimeCheck: lifetimeCheck, leafAuthentication: .standard,
				classifier: .opaque, postCommitCheck: nil)
		}

		package static func create(
			_ provider: any MLS.CipherSuiteProvider,
			groupID: Data,
			keyPackage: KeyPackage,
			carrier: LargeObjectCarrier,
			leafSecretKey: MLS.HpkeSecretKey,
			extensions: [MLS.Extension],
			epochSecret: SecretBytes,
			lifetimeCheck: MLS.LifetimeCheck,
			leafAuthentication: LeafAuthentication,
			classifier: CustomProposalClassifier,
			postCommitCheck: StateCheck?
		) throws -> Group {
			let contextExtensions =
				extensions.filter { $0.type != Draft01.ExtensionType.slimMLS }
				+ [MLS.Slim.slimMLSExtension]
			try contextExtensions.checkUniqueTypes()
			guard
				keyPackage.leafNode.capabilities.extensions.contains(
					Draft01.ExtensionType.slimMLS)
			else { throw WireRuleError.slimMLSExtensionRequired }

			var resolver = LargeObjectResolver()
			try resolver.add(carrier, using: provider)
			let resolved = try ResolvedKeyPackage(
				resolving: keyPackage, from: resolver, using: provider)
			let leaf = resolved.leaf
			guard let encryptionKey = leaf.encryptionKey else {
				throw UnresolvedReferences(
					missing: [ReferenceID(leaf.leafNode.encryptionKeyRef)])
			}

			let (record, view) = try EngineProjection.storage(for: leaf)
			let tree = MLS.TreeKEM.RatchetTree(singleLeaf: record)
			let context = MLS.GroupContext(
				version: .mls10, cipherSuite: provider.cipherSuite,
				groupID: groupID, epoch: 0, treeHash: try tree.treeHash(provider),
				confirmedTranscriptHash: Data(), extensions: contextExtensions)
			let memberViews = [MLS.LeafIndex(value: 0): view]
			let members = EngineProjection.memberRoster(of: memberViews)
			try resolved.validate(
				groupContext: context,
				roster: MLS.GroupEngine.LeafPolicyRoster(
					groupRequirements: try MLS.GroupEngine.requiredCapabilities(
						in: contextExtensions),
					memberCredentialTypes: members.credentialTypes,
					memberCapabilities: Array(members.byLeaf.values)),
				currentTime: lifetimeCheck.unixSeconds, using: provider)

			let fanOut = try MLS.KeySchedule.fromEpochSecret(
				provider, epochSecret: epochSecret)
			let confirmationTag = try MLS.Framing.confirmationTag(
				provider, confirmationKey: fanOut.confirmationKey,
				confirmedTranscriptHash: Data())
			var core = MLS.GroupEngine.Core<EngineProjection>(
				context: context, tree: tree, memberViews: memberViews,
				interimTranscriptHash: try MLS.Framing.interimTranscriptHash(
					provider, confirmed: Data(),
					confirmationTag: confirmationTag),
				epoch: MLS.EpochSecrets(retaining: fanOut),
				resumptionPsks: [0: fanOut.resumptionPsk])
			try core.installMessageSecrets(
				context: context, senderDataSecret: fanOut.senderDataSecret,
				encryptionSecret: fanOut.encryptionSecret,
				applicationExportSecret: fanOut.applicationExportSecret)
			return Group(
				core: core,
				membership: MLS.Membership(
					leafIndex: MLS.LeafIndex(value: 0),
					secretKeys: [0: leafSecretKey]),
				keys: [leaf.leafNode.encryptionKeyRef: encryptionKey],
				leafAuthentication: leafAuthentication,
				signatures: [leaf.leafNode.signatureRef: leaf.signature],
				classifier: classifier, postCommitCheck: postCommitCheck)
		}

		/// Builds the joined group from a Welcome's decrypted contents: the
		/// joined `context`, its slim ratchet `tree`, the GroupInfo `signer`, the
		/// joiner, PSK and path secrets, and the joiner's own leaf secret.
		/// `pskSecret` is all-zero (`Nh` bytes) when the Welcome names no PSKs.
		///
		/// Preconditions: the caller has verified the GroupInfo signature
		/// against the `signer` leaf, that the cipher suite and version match
		/// the joiner's KeyPackage, and that `myLeafIndex` is the leaf equal to
		/// that KeyPackage's leaf. Objects the tree references resolve from
		/// `carrier`; HPKE keys it cannot resolve stay unresolved (-01 §10.1).
		/// A leaf's credential, signature key or signature that cannot be
		/// resolved throws ``UnresolvedReferences``: RFC 9420 §12.4.3.1 has the
		/// joiner verify every leaf, and this package's reading is that the
		/// carrier must therefore hold them all. A `context` without the
		/// `slim_mls` extension is rejected (-01 §12); so is a joiner leaf that
		/// does not list it, which is this package's reading, not the draft's.
		package static func makeJoined(
			_ provider: any MLS.CipherSuiteProvider,
			context: MLS.GroupContext,
			tree nodes: [Node?],
			carrier: LargeObjectCarrier,
			signer: MLS.LeafIndex,
			myLeafIndex: MLS.LeafIndex,
			leafSecretKey: MLS.HpkeSecretKey,
			joinerSecret: SecretBytes,
			pskSecret: SecretBytes,
			pathSecret: SecretBytes?,
			confirmationTag: MLS.ConfirmationTag,
			leafAuthentication: LeafAuthentication,
			classifier: CustomProposalClassifier,
			postJoinCheck: StateCheck? = nil,
			postCommitCheck: StateCheck? = nil
		) throws -> Group {
			let slim = Draft01.ExtensionType.slimMLS
			guard context.extensions.contains(where: { $0.type == slim }) else {
				throw WireRuleError.slimMLSExtensionRequired
			}
			guard let last = nodes.last else { throw MLS.TreeKEM.TreeError.emptyTree }
			guard last != nil else { throw MLS.TreeKEM.TreeError.trailingBlankLeaves }
			var resolver = LargeObjectResolver()
			try resolver.add(carrier, using: provider)

			var treeNodes: [MLS.TreeKEM.TreeNode<HPKEPublicKeyRef>?] = []
			var leaves: [(index: MLS.LeafIndex, leaf: ResolvedLeafNode)] = []
			var keys: [HPKEPublicKeyRef: MLS.HpkePublicKey] = [:]
			var signatures: [SignatureRef: Signature] = [:]
			var missing: Set<ReferenceID> = []
			for (position, node) in nodes.enumerated() {
				switch node {
				case nil: treeNodes.append(nil)
				case .leaf(let leafNode):
					let index = MLS.LeafIndex(value: UInt32(position / 2))
					if index == myLeafIndex {
						guard
							leafNode.capabilities.extensions.contains(
								slim)
						else {
							throw WireRuleError.slimMLSExtensionRequired
						}
					}
					treeNodes.append(.leaf(try leafNode.record))
					do {
						let leaf = try ResolvedLeafNode(
							resolving: leafNode, from: resolver,
							using: provider,
							authentication: leafAuthentication)
						leaves.append((index, leaf))
						signatures[leafNode.signatureRef] = leaf.signature
						if let key = leaf.encryptionKey {
							keys[leafNode.encryptionKeyRef] = key
						}
					} catch let error as UnresolvedReferences {
						missing.formUnion(error.missing)
					}
				case .parent(let parent):
					treeNodes.append(.parent(parent))
					switch resolver.resolve(
						parent.encryptionKey, using: provider)
					{
					case .resolved(let key): keys[parent.encryptionKey] = key
					case .unresolved: break
					case .invalid(let error): throw error
					}
				}
			}
			if !missing.isEmpty { throw UnresolvedReferences(missing: missing) }
			let tree = try MLS.TreeKEM.RatchetTree(nodes: treeNodes)

			try MLS.GroupEngine.validateJoinedTree(
				tree, nodeKeys: Array(keys.values), treeHash: context.treeHash,
				provider: provider)
			_ = try EngineProjection.validatedRoster(
				leaves, groupID: context.groupID,
				groupRequirements: try MLS.GroupEngine.requiredCapabilities(
					in: context.extensions),
				provider: provider)
			guard tree.leaf(at: signer) != nil else {
				throw MLS.GroupError.blankSignerLeaf
			}
			guard tree.leaf(at: myLeafIndex) != nil else {
				throw MLS.GroupError.ownLeafNotFound
			}

			let epoch = try MLS.KeySchedule.fromJoinerSecret(
				provider, joinerSecret: joinerSecret, pskSecret: pskSecret,
				groupContext: try context.mlsEncoded())
			let (core, membership) = try MLS.GroupEngine.Core<EngineProjection>
				.makeJoined(
					MLS.GroupEngine.JoinInput(
						context: context, tree: tree,
						memberViews: Dictionary(
							uniqueKeysWithValues: leaves.map {
								($0.index, $0.leaf.view)
							}),
						signer: signer, myLeafIndex: myLeafIndex,
						leafSecretKey: leafSecretKey,
						pathSecret: pathSecret, epoch: epoch,
						confirmationTag: confirmationTag),
					provider: provider, postJoinCheck: postJoinCheck)
			return Group(
				core: core, membership: membership, keys: keys,
				leafAuthentication: leafAuthentication, signatures: signatures,
				classifier: classifier, postCommitCheck: postCommitCheck)
		}

		/// Every object the current tree references that this member holds:
		/// credentials, signature keys, leaf and batch signatures, and HPKE
		/// keys. A Welcome's carrier is built from it.
		package func treeObjects() -> LargeObjectCarrier {
			LargeObjectCarrier(
				hpkePublicKeys: Array(keys.values),
				signaturePublicKeys: core.memberViews.values.map(\.signatureKey),
				credentials: core.memberViews.values.map(\.credential),
				signatures: Array(signatures.values))
		}

		/// Adds the HPKE public keys in `carrier` that the current tree
		/// references and this member does not yet hold. Each key is validated
		/// once, here. Objects the tree does not reference are ignored. On a throw
		/// no key is added.
		public mutating func supply(
			_ carrier: LargeObjectCarrier, using provider: any MLS.CipherSuiteProvider
		) throws {
			let slots = treeSlots
			var supplied = keys
			for key in carrier.hpkePublicKeys {
				let ref = try HPKEPublicKeyRef.compute(for: key, using: provider)
				guard slots.contains(ref), supplied[ref] == nil else { continue }
				try provider.validateHpkePublicKey(key)
				supplied[ref] = key
			}
			keys = supplied
		}
	}
}
