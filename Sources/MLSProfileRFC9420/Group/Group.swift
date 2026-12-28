import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSKeySchedule
import MLSTreeKEM
import MLSTreeMath
import SecretBytes

extension MLS.RFC9420 {
	/// A member's view of one RFC 9420 group: the tree, the current
	/// `GroupContext`, and everything needed to process the next Welcome
	/// or Commit. Value type, no actors or shared mutable state — the app
	/// owns storage, this owns nothing but its own fields.
	public struct Group: Sendable {
		/// The client-agnostic group state (context, tree, transcript, epoch
		/// secrets, PSKs, receive-side message-secret state, exporter tree).
		public internal(set) var core: GroupCore

		/// The one local client this group is for.
		var membership: Membership

		// Convenience accessors for the group-wide state in `core`.
		public internal(set) var context: GroupContext {
			get { core.context }
			set { core.context = newValue }
		}
		package var tree: MLS.RFC9420.RatchetTree {
			core.tree
		}

		package mutating func replaceTree(_ newTree: MLS.RFC9420.RatchetTree) throws {
			try core.replaceTree(newTree)
		}
		public internal(set) var interimTranscriptHash: Data {
			get { core.interimTranscriptHash }
			set { core.interimTranscriptHash = newValue }
		}
		public internal(set) var epoch: EpochSecrets {
			get { core.epoch }
			set { core.epoch = newValue }
		}
		/// See `RetentionPolicy`. Lowering it prunes immediately (via `core`'s
		/// own `didSet`), not at the next commit.
		public var retention: RetentionPolicy {
			get { core.retention }
			set { core.retention = newValue }
		}
		var resumptionPsks: [UInt64: SecretBytes] {
			get { core.resumptionPsks }
			set { core.resumptionPsks = newValue }
		}
		var messageSecrets: [UInt64: MessageSecrets] {
			get { core.messageSecrets }
			set { core.messageSecrets = newValue }
		}
		var exporterTrees: [UInt64: MLS.Extensions.ExporterTree] {
			get { core.exporterTrees }
			set { core.exporterTrees = newValue }
		}

		/// This client's leaf.
		public var myLeafIndex: MLS.LeafIndex { membership.leafIndex }

		mutating func pruneResumptionPsks(currentEpoch: UInt64) {
			core.pruneResumptionPsks(currentEpoch: currentEpoch)
		}

		init(core: GroupCore, membership: Membership) {
			self.core = core
			self.membership = membership
		}
	}
}

extension MLS.RFC9420.Group {
	/// The joiner's own key material — never carried on the wire, always
	/// supplied by the caller from wherever it stores its own KeyPackage's
	/// private halves.
	public struct JoinerCredentials: Sendable {
		public var keyPackage: MLS.RFC9420.KeyPackage
		public var initKey: MLS.HpkeSecretKey
		/// The leaf HPKE secret key.
		public var encryptionKey: MLS.HpkeSecretKey

		public init(
			keyPackage: MLS.RFC9420.KeyPackage, initKey: MLS.HpkeSecretKey,
			encryptionKey: MLS.HpkeSecretKey
		) {
			self.keyPackage = keyPackage
			self.initKey = initKey
			self.encryptionKey = encryptionKey
		}
	}

	/// Verifies every non-blank leaf of `tree`: its own signature, its
	/// capabilities and credential type against the group's, and that no two
	/// members share a `signature_key` (RFC 9420 §7.3). Decodes the leaves and
	/// hands them to the engine's `validatedRoster`, where those checks are
	/// written.
	///
	/// The `encryption_key` half of §7.3's uniqueness rule is
	/// `validateNoDuplicateEncryptionKeys`, on the tree.
	///
	/// Returns the verified roster, which `joining` reports to the app; `create`
	/// discards it. A separate function so tests can call it directly.
	@discardableResult
	static func validateLeaves(
		_ tree: MLS.RFC9420.RatchetTree, groupID: Data,
		groupExtensions: [MLS.RFC9420.Extension],
		_ provider: any MLS.CipherSuiteProvider
	) throws -> [MLS.RFC9420.RosterEntry] {
		let groupRequirements = try groupExtensions.requiredCapabilities()
		let leaves = try tree.nonBlankLeaves().map {
			(
				index: $0.index,
				leaf: try MLS.RFC9420.LeafNode(mlsEncoded: $0.record.encoded)
			)
		}
		return try MLS.RFC9420.EngineProjection.validatedRoster(
			leaves, groupID: groupID, groupRequirements: groupRequirements,
			provider: provider)
	}

	/// Validates a Welcome under RFC 9420 §12.4.3.1 and builds the group, returned
	/// as a `PendingJoin`. The application checks `roster` (the credentials it is
	/// about to trust, §5.3.1) and `signer`, then adopts the group with `apply()`
	/// or drops the value to decline.
	///
	/// The checks run in a different order from the RFC's. The `GroupInfo`
	/// signature check (the RFC's bullet 5) reads its verification key from the
	/// tree at leaf `signer`, so the tree checks (bullet 8) run first: the key then
	/// comes from a leaf whose own signature is already verified, in a tree already
	/// matched to the context's tree hash. The order changes only which error a
	/// Welcome with several faults reports. Each step in the body names the RFC
	/// bullet it corresponds to.
	///
	/// `externalTree` is the out-of-band TLS-encoded `ratchet_tree`, decoded
	/// strictly: trailing bytes are an error, and empty bytes are a malformed tree,
	/// not an absent one. It takes precedence over the `ratchet_tree` extension;
	/// with neither present the join throws `missingRatchetTree`.
	///
	/// `psk` resolves a `PreSharedKeyID` to its secret. Returning nil throws
	/// `unresolvedPreSharedKey` — RFC 9420: "if a PreSharedKeyID is part of the
	/// GroupSecrets and the client is not in possession of the corresponding PSK,
	/// return an error."
	///
	/// The caller must verify that `group_id` is unique among the groups this
	/// client already participates in (§12.4.3.1): the library holds one `Group`
	/// and knows nothing of the caller's others. `PendingJoin.context` carries the
	/// `groupID` for that check.
	///
	/// `PendingJoin.consumedKeyPackage` is the reference of the joiner's own
	/// KeyPackage (`credentials.keyPackage`, the one this Welcome was addressed
	/// to).
	/// The app should delete this KeyPackage, unless it is a last-resort one.
	public static func joining(
		_ provider: any MLS.CipherSuiteProvider,
		welcome: MLS.RFC9420.Welcome,
		credentials: JoinerCredentials,
		externalTree: Data? = nil,
		psk: (MLS.RFC9420.PreSharedKeyIdentifier) throws -> SecretBytes?
	) throws -> MLS.RFC9420.PendingJoin {
		// bullet 1
		guard welcome.cipherSuite == credentials.keyPackage.cipherSuite else {
			throw MLS.RFC9420.GroupError.cipherSuiteMismatch
		}
		let keyPackageRef = try credentials.keyPackage.reference(provider)

		// bullet 2
		let groupSecrets = try welcome.decryptGroupSecrets(
			provider, keyPackageRef: keyPackageRef, initKey: credentials.initKey)

		// bullet 3, structural half. RFC 9420 §12.4.3.1: "if a PreSharedKeyID
		// has type resumption with usage reinit or branch, verify that it is
		// the only such PSK." "Such" is anaphoric to "resumption with usage
		// reinit or branch", so this is read as: at most one resumption PSK of
		// usage reinit/branch (external/application PSKs may accompany it).
		// Purely structural, so it precedes both the capability gate below and
		// any resolution or derivation. That gate today rejects every
		// reinit/branch usage regardless; keeping this check independent keeps
		// the MUST enforced for when the gate is relaxed.
		let reinitOrBranchPSKs = groupSecrets.psks.filter {
			if case .resumption(let resumption, _) = $0 {
				return resumption.usage == .reinit || resumption.usage == .branch
			}
			return false
		}.count
		guard reinitOrBranchPSKs <= 1 else {
			throw MLS.RFC9420.GroupError.resumptionPSKNotSole
		}

		// bullet 3, capability + custody half. Resumption PSKs with usage
		// reinit/branch carry semantic rules (the Welcome's epoch being 1, and
		// the §11.2/§11.3 referenced-group checks) meaningless without ReInit/
		// branching support, which this project defers project-wide. Rejected
		// outright rather than silently accepted with those checks unenforced.
		var resolvedPsks: [(encodedID: Data, psk: SecretBytes)] = []
		for id in groupSecrets.psks {
			if case .resumption(let resumption, _) = id,
				resumption.usage != .application
			{
				throw MLS.RFC9420.GroupError.unsupportedResumptionUsage
			}
			guard let secret = try psk(id) else {
				throw MLS.RFC9420.GroupError.unresolvedPreSharedKey
			}
			resolvedPsks.append((try id.mlsEncoded(), secret))
		}
		let pskSecret = try MLS.KeySchedule.pskSecret(provider, psks: resolvedPsks)

		// bullet 4. A zero-length joiner_secret cannot key the schedule --
		// GroupSecrets decode already rejects it (SecretBytes non-empty by
		// construction), so a hostile/malformed Welcome fails before it
		// reaches this point.
		let (groupInfo, epoch) = try welcome.decryptGroupInfo(
			provider, joinerSecret: groupSecrets.joinerSecret, pskSecret: pskSecret)
		try groupInfo.groupContext.requireEpoch(
			below: MLS.RFC9420.GroupContext.joinEpochLimit)

		// tree decode, ahead of the RFC's own ordering (see doc comment)
		let nodes: [MLS.RFC9420.Node?]
		if let externalTree {
			nodes = try MLS.RFC9420.decodeRatchetTree(externalTree)
		} else if let extensionTree = try groupInfo.ratchetTreeExtension() {
			nodes = extensionTree
		} else {
			throw MLS.RFC9420.GroupError.missingRatchetTree
		}
		try MLS.RFC9420.validateNoTrailingBlank(nodes)
		let tree = try MLS.RFC9420.RatchetTree(nodes)

		// bullet 8 (tree-integrity sub-bullets, plus every non-blank
		// leaf's own signature -- §7.3's authenticity half, plus, since
		// phase 6, the policy half: capability/extension consistency,
		// mutual credential support, `required_capabilities`). Lifetime
		// bounds stay caller opt-ins -- unlike a signature, a lifetime
		// judgement needs a clock,
		// which aren't this function's job to adjudicate.
		try MLS.GroupEngine.validateJoinedTree(
			tree, nodeKeys: tree.nonBlankNodeKeys(),
			treeHash: groupInfo.groupContext.treeHash, provider: provider)
		// The roster the app adjudicates before adopting: every member's
		// leaf and presentation, each a signature-verified binding by construction
		// (this pass checks every leaf's own signature). Whether the app *trusts* a
		// credential is its §5.3.1 judgement, not this library's.
		let roster = try validateLeaves(
			tree, groupID: groupInfo.groupContext.groupID,
			groupExtensions: groupInfo.groupContext.extensions, provider)

		// bullet 7. RFC 9420 §10.1 pairs these two in one sentence --
		// "Verify that the cipher suite and protocol version of the
		// KeyPackage match those in the GroupContext" -- so they are one
		// check, not a cipher-suite check with a version check bolted on.
		// The version half has no bite today (`mls10` is the only value
		// RFC 9420 defines, and this profile's `Message` decoder rejects
		// anything else at its dispatch point), but this library exists to
		// produce protocol variants: the moment a second version is
		// representable, a joiner that never compares versions accepts
		// whatever the inviter claims.
		guard groupInfo.groupContext.cipherSuite == credentials.keyPackage.cipherSuite
		else {
			throw MLS.RFC9420.GroupError.cipherSuiteMismatch
		}
		guard groupInfo.groupContext.version == credentials.keyPackage.version else {
			throw MLS.RFC9420.GroupError.protocolVersionMismatch
		}

		// bullet 5
		guard let signerLeaf = tree.leaf(at: groupInfo.signer) else {
			throw MLS.RFC9420.GroupError.blankSignerLeaf
		}
		let signerLeafNode = try MLS.RFC9420.LeafNode(mlsEncoded: signerLeaf.encoded)
		try groupInfo.verifySignature(provider, signatureKey: signerLeafNode.signatureKey)

		// bullet 9 -- find our own leaf by byte-exact LeafNode equality,
		// not by comparing individual fields (a field-wise match could
		// paper over a signature the tree never actually verified).
		let ownEncoded = try credentials.keyPackage.leafNode.mlsEncoded()
		guard
			let (myLeafIndex, _) = tree.nonBlankLeaves().first(where: {
				$0.record.encoded == ownEncoded
			})
		else {
			throw MLS.RFC9420.GroupError.ownLeafNotFound
		}

		// bullets 10, 13 and 14
		let (core, membership) = try MLS.GroupEngine.Core<MLS.RFC9420.EngineProjection>
			.makeJoined(
				MLS.GroupEngine.JoinInput(
					context: groupInfo.groupContext, tree: tree,
					memberViews: try MLS.RFC9420.EngineProjection.memberViews(
						of: tree),
					signer: groupInfo.signer,
					myLeafIndex: myLeafIndex,
					leafSecretKey: credentials.encryptionKey,
					pathSecret: groupSecrets.pathSecret, epoch: epoch,
					confirmationTag: groupInfo.confirmationTag),
				provider: provider)
		let group = MLS.RFC9420.Group(
			core: MLS.RFC9420.GroupCore(state: core), membership: membership)

		return MLS.RFC9420.PendingJoin(
			roster: roster, signer: groupInfo.signer,
			consumedKeyPackage: keyPackageRef, context: group.context,
			myLeafIndex: group.myLeafIndex, group: group)
	}
}
