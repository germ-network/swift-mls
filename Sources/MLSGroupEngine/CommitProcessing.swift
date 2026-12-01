import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSKeySchedule
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes

extension MLS.GroupEngine {
	/// A commit whose framing the profile has already authenticated, with its
	/// proposal list resolved, in the terms the engine processes. The profile
	/// keeps everything that depends on its framing: the transcript-hash input
	/// bytes (which embed the wire format) and the confirmation tag are read
	/// from the frame, not rebuilt here.
	package struct CommitInput<P: GroupProjection> {
		package let committer: MLS.LeafIndex
		/// In list order, each with the sender that framed it.
		package let proposals: [(proposal: P.Proposal, sender: MLS.Sender)]
		/// The committer's new leaf and its path nodes, with each node key
		/// resolved by the profile. The engine derives each node's slot from
		/// that key, so a slot can only be the commitment to the key it came with.
		package let path: (leaf: P.Leaf, nodes: [MLS.TreeKEM.PathNode<MLS.HpkePublicKey>])?
		package let confirmedTranscriptHashInput: Data
		package let confirmationTag: MLS.ConfirmationTag
		/// Secrets for resolved Updates that a migration supplied, keyed by the
		/// Update leaf's own key: the fallback when no pending self-Update
		/// covers the key a commit installs at a local leaf.
		package let migratedUpdateSecrets: [MLS.HpkePublicKey: MLS.HpkeSecretKey]

		package init(
			committer: MLS.LeafIndex,
			proposals: [(proposal: P.Proposal, sender: MLS.Sender)],
			path: (leaf: P.Leaf, nodes: [MLS.TreeKEM.PathNode<MLS.HpkePublicKey>])?,
			confirmedTranscriptHashInput: Data, confirmationTag: MLS.ConfirmationTag,
			migratedUpdateSecrets: [MLS.HpkePublicKey: MLS.HpkeSecretKey] = [:]
		) {
			self.committer = committer
			self.proposals = proposals
			self.path = path
			self.confirmedTranscriptHashInput = confirmedTranscriptHashInput
			self.confirmationTag = confirmationTag
			self.migratedUpdateSecrets = migratedUpdateSecrets
		}
	}

	/// A validated commit: the effects for the application to adjudicate,
	/// and the epoch delta to apply once it has.
	package struct ValidatedCommit<P: GroupProjection>: ~Copyable, Sendable {
		package let effects: MLS.CommitEffects
		package let delta: EpochDelta<P>

		package init(effects: MLS.CommitEffects, delta: consuming EpochDelta<P>) {
			self.effects = effects
			self.delta = delta
		}
	}
}

extension MLS.GroupEngine.Core {
	/// RFC 9420 §12.4.2 from proposal validation onward, for a commit whose
	/// framing is already authenticated. Never mutates `self` or
	/// `memberships`: every change is in the returned delta.
	///
	/// A commit that removes every local membership is a full eviction: its
	/// delta is terminal and its effects report only the removals.
	/// `postCommitCheck` sees the new context and tree of any other commit
	/// after its confirmation tag verifies, and rejects the commit by throwing.
	package func validatedCommit(
		_ commit: MLS.GroupEngine.CommitInput<P>,
		memberships: [MLS.Membership],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes?,
		currentTime: UInt64?,
		provider: any MLS.CipherSuiteProvider,
		postCommitCheck: (
			(MLS.GroupContext, MLS.TreeKEM.RatchetTree<P.Slot>) throws -> Void
		)? = nil
	) throws -> MLS.GroupEngine.ValidatedCommit<P> {
		fatalError("unimplemented")
	}

	/// Resumption ids resolve from this group's own retained history;
	/// everything else goes to `external`. A `reinit` or `branch` usage is
	/// rejected: those carry §12.4.3.1 rules that need ReInit or branching.
	package func resolvedPsk(
		for id: MLS.PreSharedKeyIdentifier,
		external: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes?
	) throws -> SecretBytes? {
		guard case .resumption(let resumption, _) = id else {
			return try external(id)
		}
		guard resumption.usage == .application else {
			throw MLS.GroupError.unsupportedResumptionUsage
		}
		guard resumption.groupID == context.groupID else {
			throw MLS.GroupError.wrongGroup
		}
		return resumptionPsks[resumption.epoch]
	}

	/// Decaps the committer's path for one local membership, against that
	/// membership's own held keys and pending self-Update, returning its
	/// new-epoch keys and the `commit_secret` it derives.
	package func decappedKeys(
		for membership: MLS.Membership,
		pathNodes: [MLS.TreeKEM.PathNode<P.Slot>],
		provisionalTree: MLS.TreeKEM.RatchetTree<P.Slot>,
		committer: MLS.LeafIndex,
		provisionalContextEncoded: Data,
		blankedNodes: Set<UInt32>,
		addedLeaves: Set<MLS.LeafIndex>,
		migratedUpdateSecrets: [P.Slot: MLS.HpkeSecretKey],
		provider: any MLS.CipherSuiteProvider
	) throws -> (keys: [UInt32: MLS.HpkeSecretKey], commitSecret: SecretBytes) {
		// Stale keys go before the fresh ones arrive (prune-before-merge prevents a
		// stale entry from overwriting a fresh one at the same node; §7.5's MUST is
		// the deletion itself), pruned against this membership's own path.
		var keys = MLS.GroupEngine.prunedSecretKeys(
			heldSecretKeys: membership.secretKeys, ownLeaf: membership.leafIndex,
			blankedNodes: blankedNodes, senderIndex: committer,
			leafCount: provisionalTree.leafCount)
		// Seed this membership's committed self-Update leaf key: retain every
		// proposed secret, install the one whose commitment matches what the
		// provisional tree actually placed at this leaf. A group-held
		// `pendingUpdate` entry wins; otherwise fall back to a migration-supplied
		// secret attached to the resolved entry for that Update.
		let installedSlot = provisionalTree.leaf(at: membership.leafIndex)?.encryptionKey
		if let pending = membership.pendingUpdate, pending.epoch == context.epoch,
			let installedSlot,
			let match = try pending.updates.first(where: {
				try P.Slot.commitment(to: $0.publicKey, provider) == installedSlot
			})
		{
			keys[pending.node] = match.secret
		} else if let installedSlot, let secret = migratedUpdateSecrets[installedSlot] {
			keys[2 * membership.leafIndex.value] = secret
		}
		let result = try provisionalTree.decapCommitPath(
			heldSecretKeys: keys, sender: committer, pathNodes: pathNodes,
			groupContext: provisionalContextEncoded, excluding: addedLeaves, provider)
		for (node, secretKey) in result.nodeSecretKeys { keys[node] = secretKey }
		return (keys, result.commitSecret)
	}
}

extension MLS.GroupEngine {
	/// The §5.3.1 membership and credential effects of a commit, shared by
	/// receive and send. `epochAdvanced` is nil for a full eviction;
	/// `committerChange` is the committer's own path-leaf refresh. A removed
	/// local membership also yields `membershipRemoved`.
	package static func commitEffects(
		committer: MLS.LeafIndex,
		epochAdvanced: MLS.CommitEffect?,
		added: [(leaf: MLS.LeafIndex, presentation: MLS.CredentialPresentation)],
		updateChanges: [(
			leaf: MLS.LeafIndex, old: MLS.CredentialPresentation,
			new: MLS.CredentialPresentation
		)],
		committerChange: (
			leaf: MLS.LeafIndex, old: MLS.CredentialPresentation,
			new: MLS.CredentialPresentation
		)?,
		removedLeaves: [MLS.LeafIndex],
		localMembershipLeaves: Set<MLS.LeafIndex>,
		appDataUpdates: [MLS.Extensions.AppDataUpdate],
		customProposals: [(type: MLS.ProposalType, body: Data)]
	) -> MLS.CommitEffects {
		// Emitted in §12.3 application order — update, then remove, then add — so
		// the stream is replayable against a leaf-indexed roster: an Add fills the
		// leftmost blank, which a Remove in the SAME commit may have just freed, so
		// `removed` MUST precede `added` for that leaf, or a replay would delete the
		// member it just added.
		var events: [MLS.CommitEffect] = []
		if let epochAdvanced { events.append(epochAdvanced) }
		for change in updateChanges + (committerChange.map { [$0] } ?? []) {
			events.append(
				change.old == change.new
					? .updated(leaf: change.leaf)
					: .credentialReplaced(
						leaf: change.leaf, old: change.old, new: change.new)
			)
		}
		for leaf in removedLeaves {
			events.append(.removed(leaf: leaf))
			if localMembershipLeaves.contains(leaf) {
				events.append(.membershipRemoved(leaf: leaf, committer: committer))
			}
		}
		for entry in added {
			events.append(.added(leaf: entry.leaf, presentation: entry.presentation))
		}
		// App-data effects follow the membership stream, in proposal-list order —
		// they touch no roster slot, so they carry no §12.3 replay ordering.
		for update in appDataUpdates {
			events.append(.appDataUpdate(update))
		}
		for custom in customProposals {
			events.append(.customProposal(type: custom.type, body: custom.body))
		}
		return MLS.CommitEffects(events)
	}

	/// RFC 9420 §7.5: "After processing the update, each recipient MUST
	/// delete outdated key material." Drops keys at blanked nodes and on the
	/// committer's direct path, then keeps only `ownLeaf`'s own path.
	package static func prunedSecretKeys(
		heldSecretKeys: [UInt32: MLS.HpkeSecretKey], ownLeaf: MLS.LeafIndex,
		blankedNodes: Set<UInt32>, senderIndex: MLS.LeafIndex?, leafCount: MLS.LeafCount
	) -> [UInt32: MLS.HpkeSecretKey] {
		// Three-step order: drop keys at blanked nodes, drop keys on the committer's
		// direct path, then keep only what is still on our own path. Steps 1-2 must
		// precede the merge of fresh keys, or a stale entry overwrites a fresh one.
		var stale = blankedNodes
		if let senderIndex {
			stale.formUnion(
				MLS.TreeMath.directPath(
					from: 2 * senderIndex.value, leafCount: leafCount
				).map(\.path))
		}

		var ownNodes: Set<UInt32> = [2 * ownLeaf.value]
		ownNodes.formUnion(
			MLS.TreeMath.directPath(
				from: 2 * ownLeaf.value, leafCount: leafCount
			).map(\.path))

		return heldSecretKeys.filter { node, _ in
			!stale.contains(node) && ownNodes.contains(node)
		}
	}

	/// RFC 9420 §12.4.2: "Verify that none of the public keys in the
	/// UpdatePath appear in any node of the new ratchet tree." A key repeated
	/// within the path is refused with the same error.
	package static func checkUpdatePathKeysAreFresh<Slot: MLS.TreeKEM.NodeKeySlot>(
		_ keys: [Slot], in tree: MLS.TreeKEM.RatchetTree<Slot>
	) throws {
		var existing: Set<Slot> = []
		for i in 0..<tree.serializedNodeCount {
			if MLS.TreeMath.isLeaf(i) {
				if let record = tree.leaf(at: .init(value: i / 2)) {
					existing.insert(record.encryptionKey)
				}
			} else if let parent = tree.parent(at: i) {
				existing.insert(parent.encryptionKey)
			}
		}

		// A key repeated within the path itself is refused with the same error.
		// This is this implementation's choice (§16.7's distinctness), checked
		// here because it must be refused before the path is signed or merged.
		var seen = Set<Slot>()
		for key in keys where existing.contains(key) || !seen.insert(key).inserted {
			throw MLS.GroupError.updatePathReusesEncryptionKey
		}
	}

	/// The decoded `required_capabilities` extension, or nil if absent.
	package static func requiredCapabilities(
		in extensions: [MLS.Extension]
	) throws -> MLS.RequiredCapabilities? {
		guard
			let ext = extensions.first(where: {
				$0.type == MLS.ExtensionType(.requiredCapabilities)
			})
		else { return nil }
		var reader = MLS.Reader(ext.data)
		let parsed = try MLS.RequiredCapabilities(from: &reader)
		try reader.finish()
		return parsed
	}
}

extension MLS.GroupEngine.LeafView {
	package var presentation: MLS.CredentialPresentation {
		MLS.CredentialPresentation(credential: credential, signatureKey: signatureKey)
	}
}
