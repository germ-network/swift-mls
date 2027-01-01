import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSKeySchedule
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes

extension MLS.GroupEngine {
	/// A Join the profile has decrypted and authenticated:
	/// * the tree has passed `validateJoinedTree` and `validatedRoster`,
	/// * the GroupInfo signature has verified against the signer's leaf,
	/// * the joiner's own leaf has been found.
	package struct JoinInput<P: GroupProjection> {
		package let context: MLS.GroupContext
		package let tree: MLS.TreeKEM.RatchetTree<P.Slot>
		package let memberViews: [MLS.LeafIndex: LeafView<P.Slot>]
		package let signer: MLS.LeafIndex
		package let myLeafIndex: MLS.LeafIndex
		/// The HPKE secret key for the joiner's own leaf.
		package let leafSecretKey: MLS.HpkeSecretKey
		/// The Welcome's path secret, if the committer sent one.
		package let pathSecret: SecretBytes?
		/// The epoch the profile derived while decrypting the GroupInfo.
		package let epoch: MLS.KeySchedule.Epoch
		package let confirmationTag: MLS.ConfirmationTag

		package init(
			context: MLS.GroupContext, tree: MLS.TreeKEM.RatchetTree<P.Slot>,
			memberViews: [MLS.LeafIndex: LeafView<P.Slot>],
			signer: MLS.LeafIndex, myLeafIndex: MLS.LeafIndex,
			leafSecretKey: MLS.HpkeSecretKey, pathSecret: SecretBytes?,
			epoch: MLS.KeySchedule.Epoch, confirmationTag: MLS.ConfirmationTag
		) {
			self.context = context
			self.tree = tree
			self.memberViews = memberViews
			self.signer = signer
			self.myLeafIndex = myLeafIndex
			self.leafSecretKey = leafSecretKey
			self.pathSecret = pathSecret
			self.epoch = epoch
			self.confirmationTag = confirmationTag
		}
	}

	/// RFC 9420 §12.4.3.1's tree-integrity checks on a joined tree, with the
	/// library's per-key validation, in this order:
	/// * node kinds,
	/// * each resolved node public key to reject malformed keys (library policy, not an RFC step),
	/// * the parent-hash chain,
	/// * duplicate encryption keys,
	/// * then the tree hash against `treeHash`.
	///
	/// `nodeKeys` are the resolved subset of encryption keys the profile
	/// resolved for the tree's non-blank nodes, in node-index order; each gets
	/// exactly one `validateHpkePublicKey` call. Binding those keys to the
	/// tree's slots is the profile's duty.
	package static func validateJoinedTree<Slot: MLS.TreeKEM.NodeKeySlot>(
		_ tree: MLS.TreeKEM.RatchetTree<Slot>,
		nodeKeys: [MLS.HpkePublicKey],
		treeHash: Data,
		provider: any MLS.CipherSuiteProvider
	) throws {
		try tree.validateNodeKinds()
		for key in nodeKeys { try provider.validateHpkePublicKey(key) }
		try tree.validateParentHashChain(provider)
		try tree.validateNoDuplicateEncryptionKeys()
		guard try tree.treeHash(provider) == treeHash else {
			throw MLS.TreeKEM.TreeError.treeHashMismatch
		}
	}
}

extension MLS.GroupEngine.GroupProjection {
	/// Every non-blank leaf of a joined tree under RFC 9420 §7.3: its own
	/// signature, then its policy against the whole membership, then
	/// signature-key uniqueness. Returns one roster entry per leaf, in
	/// order, each verified by construction.
	///
	/// No `currentTime`: the receive-side lifetime check is RECOMMENDED, not
	/// mandatory, and official-vector leaves are already expired.
	package static func validatedRoster(
		_ leaves: [(index: MLS.LeafIndex, leaf: Leaf)],
		groupID: Data,
		groupRequirements: MLS.RequiredCapabilities?,
		provider: any MLS.CipherSuiteProvider
	) throws -> [MLS.RosterEntry] {
		let views = leaves.map { (index: $0.index, leaf: $0.leaf, view: view(of: $0.leaf)) }
		let policyRoster = MLS.GroupEngine.LeafPolicyRoster(
			groupRequirements: groupRequirements,
			memberCredentialTypes: Set(
				views.map { MLS.GroupEngine.credentialType(of: $0.view.credential) }
			),
			memberCapabilities: views.map(\.view.capabilities))

		var seenSignatureKeys: Set<MLS.SignaturePublicKey> = []
		var roster: [MLS.RosterEntry] = []
		for (index, leaf, view) in views {
			try verifyLeaf(leaf, groupID: groupID, leafIndex: index, provider: provider)
			try MLS.GroupEngine.validateLeafPolicy(
				view, in: .treeWalk, roster: policyRoster, currentTime: nil,
				maxTotalLifetime: nil)
			guard seenSignatureKeys.insert(view.signatureKey).inserted else {
				throw MLS.GroupError.duplicateSignatureKey(leaf: index)
			}
			roster.append(MLS.RosterEntry(leaf: index, presentation: view.presentation))
		}
		return roster
	}
}

extension MLS.GroupEngine.Core {
	/// RFC 9420 §12.4.3.1 from the path secret onward: installs the path
	/// secrets, checks the confirmation tag, and builds the joined group's
	/// core and the joiner's local client.
	///
	/// `postJoinCheck` sees the joined context and tree after the
	/// confirmation tag verifies, and rejects the join by throwing.
	package static func makeJoined(
		_ join: MLS.GroupEngine.JoinInput<P>,
		provider: any MLS.CipherSuiteProvider,
		postJoinCheck: (
			(MLS.GroupContext, MLS.TreeKEM.RatchetTree<P.Slot>) throws -> Void
		)? = nil
	) throws -> (core: Self, localClient: MLS.LocalClient) {
		var secretKeys: [UInt32: MLS.HpkeSecretKey] = [
			2 * join.myLeafIndex.value: join.leafSecretKey
		]
		if let pathSecret = join.pathSecret {
			let installed = try join.tree.installPathSecrets(
				forLeaf: join.myLeafIndex, from: join.signer,
				pathSecret: pathSecret,
				provider)
			for (node, secretKey) in installed { secretKeys[node] = secretKey }
		}

		let context = join.context
		let expectedTag = try MLS.Framing.confirmationTag(
			provider, confirmationKey: join.epoch.confirmationKey,
			confirmedTranscriptHash: context.confirmedTranscriptHash)
		guard expectedTag == join.confirmationTag else {
			throw MLS.GroupError.confirmationTagMismatch
		}
		try postJoinCheck?(context, join.tree)

		var core = Self(
			context: context, tree: join.tree, memberViews: join.memberViews,
			interimTranscriptHash: try MLS.Framing.interimTranscriptHash(
				provider, confirmed: context.confirmedTranscriptHash,
				confirmationTag: join.confirmationTag),
			epoch: MLS.EpochSecrets(retaining: join.epoch),
			resumptionPsks: [context.epoch: join.epoch.resumptionPsk])
		try core.installMessageSecrets(
			context: context, senderDataSecret: join.epoch.senderDataSecret,
			encryptionSecret: join.epoch.encryptionSecret,
			applicationExportSecret: join.epoch.applicationExportSecret)
		return (
			core,
			MLS.LocalClient(leafIndex: join.myLeafIndex, secretKeys: secretKeys)
		)
	}
}
