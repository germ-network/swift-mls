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
		/// The committer's new leaf and its path nodes, each paired with its
		/// resolved HPKE key when available.
		package let path:
			(
				leaf: P.Leaf,
				nodes: [(
					node: MLS.TreeKEM.PathNode<P.Slot>,
					publicKey: MLS.HpkePublicKey?
				)]
			)?
		package let confirmedTranscriptHashInput: Data
		package let confirmationTag: MLS.ConfirmationTag
		/// Secrets for resolved Updates that a migration supplied, keyed by the
		/// Update leaf's own key: the fallback when no pending self-Update
		/// covers the key a commit installs at a local leaf.
		package let migratedUpdateSecrets: [MLS.HpkePublicKey: MLS.HpkeSecretKey]

		package init(
			committer: MLS.LeafIndex,
			proposals: [(proposal: P.Proposal, sender: MLS.Sender)],
			path: (
				leaf: P.Leaf,
				nodes: [(
					node: MLS.TreeKEM.PathNode<P.Slot>,
					publicKey: MLS.HpkePublicKey?
				)]
			)?,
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

		/// Consume the validated commit and hand back its `delta` — the supported
		/// way to move the `~Copyable` `EpochDelta` out across a module boundary
		/// after reading `effects`.
		package consuming func takeDelta() -> EpochDelta<P> {
			delta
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
		guard let senderLeaf = memberViews[commit.committer] else {
			throw MLS.GroupError.blankSenderLeaf
		}

		// 1: provisional extensions per §12.3 ("The new extensions MUST be used
		// when evaluating other proposals in this list"), then parse their
		// required_capabilities before list validation runs.
		let kinds = commit.proposals.map { P.kind(of: $0.proposal) }
		let provisionalExtensions = provisionalExtensions(applying: kinds)
		let groupRequirements = try MLS.GroupEngine.requiredCapabilities(
			in: provisionalExtensions)

		// 2: §12.2 list validation and §12.1 per-proposal validity over the
		// resolved list against provisional extensions.
		let updateChanges = try P.validateProposalList(
			commit.proposals, committer: commit.committer, tree: tree,
			memberViews: memberViews, groupContext: context,
			groupRequirements: groupRequirements,
			currentTime: currentTime, provider: provider)

		// 3: resumption PSKs and the checks below need no caller PSK, so they
		// run before the caller is asked for any.
		try preflightResumptionPsks(kinds)

		// 4: path-required. §12.4's pseudocode and §17.4's registry table give
		// the four-type set (update, remove, external_init,
		// group_context_extensions), whereas §12.4.2's receive bullet omits
		// the latter two. The four-type registry rule wins and rejects pathless
		// GCE commits §12.4 forbids.
		let pathRequired =
			kinds.isEmpty
			|| kinds.contains { kind in
				switch kind {
				case .update, .remove, .externalInit, .groupContextExtensions: true
				case .add, .preSharedKey, .reInit, .appDataUpdate, .custom: false
				}
			}
		if pathRequired && commit.path == nil {
			throw MLS.GroupError.pathRequired
		}

		// 5: ReInit-bearing commits are rejected rather than applied (RFC 9420
		// §12.4.2 forbids sending on the old group after ReInit, and ReInit is
		// not supported here; leaving it unrejected would return a live group
		// since ReInit does not perturb the key schedule).
		if kinds.contains(where: {
			if case .reInit = $0 { true } else { false }
		}) {
			throw MLS.GroupError.unsupportedReInit
		}

		// 6: apply proposals in §12.3's order (update, remove, add).
		let applied = try P.applyProposals(
			commit.proposals, committer: commit.committer, to: tree,
			memberViews: memberViews)
		var provisionalTree = applied.tree
		var provisionalMembers = applied.memberViews
		let blankedNodes = applied.blankedNodes
		let added = applied.added.map {
			(leaf: $0.leaf, presentation: $0.view.presentation)
		}
		let addedLeaves = Set(applied.added.map(\.leaf))

		// 7: eviction partition over local memberships. A removed member is
		// framing-authenticated but cannot derive the new epoch's key schedule
		// or verify the confirmation tag (§12.4.2). Full eviction returns a
		// terminal delta with only removal effects; partial eviction advances
		// using the surviving memberships.
		let removedLeaves = kinds.compactMap { kind -> MLS.LeafIndex? in
			if case .remove(let leaf) = kind { return leaf }
			return nil
		}
		let localLeaves = Set(memberships.map(\.leafIndex))
		let removedLocal = localLeaves.intersection(removedLeaves)
		let survivingMemberships = memberships.filter {
			!removedLocal.contains($0.leafIndex)
		}

		if !removedLocal.isEmpty, survivingMemberships.isEmpty {
			// Full eviction: framing-authenticated, not tag-confirmed. The
			// advance fields below are placeholders `apply` never reads; the
			// exporter tree falls back if absent on a migration-restored group.
			guard let store = messageSecrets[context.epoch],
				let resumption = resumptionPsks[context.epoch]
			else {
				throw MLS.GroupError.messageFromUnretainedEpoch(
					epoch: context.epoch)
			}
			let exporter =
				exporterTrees[context.epoch]
				?? MLS.Extensions.ExporterTree(restoringFrontier: [:])
			let effects = MLS.GroupEngine.commitEffects(
				committer: commit.committer, epochAdvanced: nil, added: [],
				updateChanges: [], committerChange: nil,
				removedLeaves: removedLeaves, localMembershipLeaves: localLeaves,
				appDataUpdates: [], customProposals: [])
			let delta = MLS.GroupEngine.EpochDelta<P>(
				base: context, baseMemberships: localLeaves,
				newContext: context, newTree: tree, newMemberViews: memberViews,
				newEpoch: epoch, newSecretKeysByLeaf: [:],
				newInterimTranscriptHash: interimTranscriptHash,
				newMessageStore: store, newExporterTree: exporter,
				newResumptionPsk: resumption, removedMemberships: removedLocal)
			return MLS.GroupEngine.ValidatedCommit(effects: effects, delta: delta)
		}

		var committerChange:
			(
				leaf: MLS.LeafIndex, old: MLS.CredentialPresentation,
				new: MLS.CredentialPresentation
			)?
		var newSecretKeysByLeaf: [MLS.LeafIndex: [UInt32: MLS.HpkeSecretKey]] = [:]
		let commitSecret: SecretBytes

		if let path = commit.path {
			// 8: path leaf source, signature, §7.3 policy (over the provisional
			// tree excluding the committer), committer-key reuse, freshness over
			// slots, HPKE key validation, path merge, and post-merge
			// signature-key uniqueness sweep.
			let pathLeafView = P.view(of: path.leaf)
			guard case .commit = pathLeafView.source else {
				throw MLS.GroupError.updatePathLeafNotCommitSource
			}
			try P.verifyLeaf(
				path.leaf, groupID: context.groupID, leafIndex: commit.committer,
				provider: provider)
			var pathMemberCapabilities: [MLS.Capabilities] = []
			var pathMemberCredentialTypes: Set<MLS.CredentialType> = []
			for (index, leaf) in provisionalMembers
			where index != commit.committer {
				pathMemberCapabilities.append(leaf.capabilities)
				pathMemberCredentialTypes.insert(
					MLS.GroupEngine.credentialType(of: leaf.credential))
			}
			try MLS.GroupEngine.validateLeafPolicy(
				pathLeafView, in: .commitUpdatePath,
				roster: MLS.GroupEngine.LeafPolicyRoster(
					groupRequirements: groupRequirements,
					memberCredentialTypes: pathMemberCredentialTypes,
					memberCapabilities: pathMemberCapabilities),
				currentTime: nil, maxTotalLifetime: nil)
			// §12.4.2's own bullet, distinct from the whole-tree freshness
			// sweep below so each is separately testable.
			guard pathLeafView.encryptionKey != senderLeaf.encryptionKey else {
				throw MLS.GroupError.updatePathReusesCommitterKey
			}

			// §12.4.2: none of the public keys in the UpdatePath appear in any
			// node of the post-proposal, pre-merge tree (or repeat within it).
			let pathNodeSlots = path.nodes.map(\.node)
			let pathSlots =
				[pathLeafView.encryptionKey] + pathNodeSlots.map(\.encryptionKey)
			try MLS.GroupEngine.checkUpdatePathKeysAreFresh(
				pathSlots, in: provisionalTree)
			for entry in path.nodes {
				if let key = entry.publicKey {
					guard
						try P.Slot.commitment(to: key, provider)
							== entry.node.encryptionKey
					else {
						throw MLS.TreeKEM.TreeError.publicKeyMismatch
					}
				}
			}
			var pathKeys: [MLS.HpkePublicKey] = []
			if let leafKey = P.encryptionKey(of: path.leaf) {
				pathKeys.append(leafKey)
			}
			pathKeys.append(contentsOf: path.nodes.compactMap(\.publicKey))
			// Library policy: validate present UpdatePath HPKE keys before merge.
			for key in pathKeys {
				try provider.validateHpkePublicKey(key)
			}

			committerChange = (
				leaf: commit.committer, old: senderLeaf.presentation,
				new: pathLeafView.presentation
			)

			let (pathRecord, pathRecordView) = try P.storage(for: path.leaf)
			try provisionalTree.applyUpdatePath(
				sender: commit.committer, leaf: pathRecord,
				pathNodes: pathNodeSlots, provider)
			provisionalMembers[commit.committer] = pathRecordView

			// §12.4.2/§7.6: whole-tree signature-key uniqueness for the path
			// leaf (checked post-merge so removing a colliding member in the
			// same commit is allowed).
			for (leafIndex, leaf) in provisionalMembers.sorted(by: {
				$0.key.value < $1.key.value
			})
			where leafIndex != commit.committer {
				guard leaf.signatureKey != pathLeafView.signatureKey else {
					throw MLS.GroupError.duplicateSignatureKey(leaf: leafIndex)
				}
			}

			// 9: provisional context (new epoch, post-merge tree hash, old
			// confirmed transcript hash, provisional extensions) and per-
			// membership decap with commit_secret agreement across survivors.
			let provisionalContextEncoded = try provisionalContext(
				tree: provisionalTree, extensions: provisionalExtensions, provider
			).mlsEncoded()
			let (keysByLeaf, agreed) = try decappedMemberships(
				survivingMemberships, expecting: nil, pathNodes: pathNodeSlots,
				provisionalTree: provisionalTree, committer: commit.committer,
				provisionalContextEncoded: provisionalContextEncoded,
				blankedNodes: blankedNodes, addedLeaves: addedLeaves,
				migratedUpdateSecrets: commit.migratedUpdateSecrets,
				provider: provider)
			guard let agreed else { throw MLS.GroupError.membershipMismatch }
			newSecretKeysByLeaf = keysByLeaf
			commitSecret = agreed
		} else {
			// §12.4.2: a commit without a path contributes an all-zero
			// commit_secret of the hash's length.
			commitSecret = try SecretBytes(
				bytes: Data(repeating: 0, count: provider.hashSize))
			newSecretKeysByLeaf = prunedMemberships(
				survivingMemberships, blankedNodes: blankedNodes,
				leafCount: provisionalTree.leafCount)
		}

		// Only the key schedule reads PSKs, so the caller is asked for them
		// after every check that needs none, in proposal order.
		let resolvedPsks = try resolvedPsks(for: kinds, external: psk)

		// 10-12: confirmed transcript hash from the framed commit input bytes,
		// new context, PSK secret, key-schedule advance, and the confirmation
		// tag, compared in constant time.
		let advance = try advanced(
			transcriptHashInput: commit.confirmedTranscriptHashInput,
			tree: provisionalTree, extensions: provisionalExtensions,
			commitSecret: commitSecret, resolvedPsks: resolvedPsks, provider)
		guard advance.confirmationTag == commit.confirmationTag else {
			throw MLS.GroupError.confirmationTagMismatch
		}
		let newContext = advance.context

		// 13: consumer post-commit check after confirmation tag verifies.
		if let postCommitCheck {
			try postCommitCheck(newContext, provisionalTree)
		}

		// 14: standalone message state, interim transcript hash, and effects.
		return try completedCommit(
			committer: commit.committer, proposals: commit.proposals,
			updateChanges: updateChanges, added: added,
			committerChange: committerChange, removedLeaves: removedLeaves,
			localLeaves: localLeaves, removedLocal: removedLocal,
			advance: advance, tree: provisionalTree, memberViews: provisionalMembers,
			newSecretKeysByLeaf: newSecretKeysByLeaf, provider)
	}

	/// The extensions in force after the commit: the last GroupContextExtensions
	/// proposal's, else the current ones.
	func provisionalExtensions(
		applying kinds: [MLS.GroupEngine.ProposalKind<P.Leaf, P.KeyPackage>]
	) -> [MLS.Extension] {
		var extensions = context.extensions
		for kind in kinds {
			if case .groupContextExtensions(let replacement) = kind {
				extensions = replacement
			}
		}
		return extensions
	}

	/// Throws if a resumption PSK among `kinds` is unusable, without asking
	/// the caller for anything.
	func preflightResumptionPsks(
		_ kinds: [MLS.GroupEngine.ProposalKind<P.Leaf, P.KeyPackage>]
	) throws {
		for kind in kinds {
			guard case .preSharedKey(let id) = kind, case .resumption = id else {
				continue
			}
			guard try resolvedPsk(for: id, external: { _ in nil }) != nil else {
				throw MLS.GroupError.unresolvedPreSharedKey
			}
		}
	}

	/// PSKs in proposal order, each encoded with its secret. Every external
	/// id is asked for, so a caller sees all that are unavailable; the first
	/// failure in proposal order is thrown.
	func resolvedPsks(
		for kinds: [MLS.GroupEngine.ProposalKind<P.Leaf, P.KeyPackage>],
		external: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes?
	) throws -> [(encodedID: Data, psk: SecretBytes)] {
		var firstFailure: (any Error)?
		var resolved: [(encodedID: Data, psk: SecretBytes)] = []
		for kind in kinds {
			guard case .preSharedKey(let id) = kind else { continue }
			do {
				guard let secret = try resolvedPsk(for: id, external: external)
				else {
					firstFailure =
						firstFailure
						?? MLS.GroupError.unresolvedPreSharedKey
					continue
				}
				resolved.append((try id.mlsEncoded(), secret))
			} catch {
				firstFailure = firstFailure ?? error
			}
		}
		if let firstFailure { throw firstFailure }
		return resolved
	}

	/// The context a path's secrets are encrypted to: the next epoch, the
	/// post-merge tree hash, and the old confirmed transcript hash.
	func provisionalContext(
		tree: MLS.TreeKEM.RatchetTree<P.Slot>, extensions: [MLS.Extension],
		_ provider: any MLS.CipherSuiteProvider
	) throws -> MLS.GroupContext {
		MLS.GroupContext(
			version: context.version, cipherSuite: context.cipherSuite,
			groupID: context.groupID, epoch: try context.nextEpoch(),
			treeHash: try tree.treeHash(provider),
			confirmedTranscriptHash: context.confirmedTranscriptHash,
			extensions: extensions)
	}

	/// Each membership decaps the committer's path. With `expecting` nil, the
	/// first membership's commit secret is the one the rest must match; the
	/// returned secret is nil only when `memberships` is empty and `expecting` is nil.
	func decappedMemberships(
		_ memberships: [MLS.Membership], expecting: SecretBytes?,
		pathNodes: [MLS.TreeKEM.PathNode<P.Slot>],
		provisionalTree: MLS.TreeKEM.RatchetTree<P.Slot>,
		committer: MLS.LeafIndex, provisionalContextEncoded: Data,
		blankedNodes: Set<UInt32>, addedLeaves: Set<MLS.LeafIndex>,
		migratedUpdateSecrets: [MLS.HpkePublicKey: MLS.HpkeSecretKey],
		provider: any MLS.CipherSuiteProvider
	) throws -> (
		keysByLeaf: [MLS.LeafIndex: [UInt32: MLS.HpkeSecretKey]],
		commitSecret: SecretBytes?
	) {
		let migratedSecretsBySlot = Dictionary(
			try migratedUpdateSecrets.map { key, secret in
				(try P.Slot.commitment(to: key, provider), secret)
			}, uniquingKeysWith: { first, _ in first })
		var agreedCommitSecret = expecting
		var keysByLeaf: [MLS.LeafIndex: [UInt32: MLS.HpkeSecretKey]] = [:]
		for membership in memberships {
			let (keys, derived) = try decappedKeys(
				for: membership, pathNodes: pathNodes,
				provisionalTree: provisionalTree, committer: committer,
				provisionalContextEncoded: provisionalContextEncoded,
				blankedNodes: blankedNodes, addedLeaves: addedLeaves,
				migratedUpdateSecrets: migratedSecretsBySlot, provider: provider)
			if let agreed = agreedCommitSecret {
				guard derived == agreed else {
					throw MLS.GroupError.divergentCommitSecret
				}
			} else {
				agreedCommitSecret = derived
			}
			keysByLeaf[membership.leafIndex] = keys
		}
		return (keysByLeaf, agreedCommitSecret)
	}

	/// Keys each membership keeps after a pathless commit: only those at
	/// blanked nodes go.
	func prunedMemberships(
		_ memberships: [MLS.Membership], blankedNodes: Set<UInt32>,
		leafCount: MLS.LeafCount
	) -> [MLS.LeafIndex: [UInt32: MLS.HpkeSecretKey]] {
		var keysByLeaf: [MLS.LeafIndex: [UInt32: MLS.HpkeSecretKey]] = [:]
		for membership in memberships {
			keysByLeaf[membership.leafIndex] = MLS.GroupEngine.prunedSecretKeys(
				heldSecretKeys: membership.secretKeys,
				ownLeaf: membership.leafIndex,
				blankedNodes: blankedNodes, senderIndex: nil, leafCount: leafCount)
		}
		return keysByLeaf
	}

	/// The transcript hash, new context, key-schedule advance and
	/// confirmation tag of a commit, from the bytes its framing contributes
	/// to the transcript.
	func advanced(
		transcriptHashInput: Data, tree: MLS.TreeKEM.RatchetTree<P.Slot>,
		extensions: [MLS.Extension], commitSecret: SecretBytes,
		resolvedPsks: [(encodedID: Data, psk: SecretBytes)],
		_ provider: any MLS.CipherSuiteProvider
	) throws -> (
		confirmedTranscriptHash: Data, context: MLS.GroupContext,
		epoch: MLS.KeySchedule.Epoch, confirmationTag: MLS.ConfirmationTag
	) {
		let confirmedTranscriptHash = try MLS.Framing.confirmedTranscriptHash(
			provider, interimBefore: interimTranscriptHash, input: transcriptHashInput)
		let newContext = MLS.GroupContext(
			version: context.version, cipherSuite: context.cipherSuite,
			groupID: context.groupID, epoch: try context.nextEpoch(),
			treeHash: try tree.treeHash(provider),
			confirmedTranscriptHash: confirmedTranscriptHash,
			extensions: extensions)
		let pskSecret = try MLS.KeySchedule.pskSecret(provider, psks: resolvedPsks)
		let newEpoch = try MLS.KeySchedule.advance(
			provider, initSecret: epoch.initSecret, commitSecret: commitSecret,
			pskSecret: pskSecret, groupContext: try newContext.mlsEncoded())
		let tag = try MLS.Framing.confirmationTag(
			provider, confirmationKey: newEpoch.confirmationKey,
			confirmedTranscriptHash: confirmedTranscriptHash)
		return (confirmedTranscriptHash, newContext, newEpoch, tag)
	}

	/// The new epoch's message state and interim transcript hash, the commit's
	/// effects, and the delta that carries them.
	func completedCommit(
		committer: MLS.LeafIndex,
		proposals: [(proposal: P.Proposal, sender: MLS.Sender)],
		updateChanges: [(
			leaf: MLS.LeafIndex, old: MLS.GroupEngine.LeafView<P.Slot>,
			new: MLS.GroupEngine.LeafView<P.Slot>
		)],
		added: [(leaf: MLS.LeafIndex, presentation: MLS.CredentialPresentation)],
		committerChange: (
			leaf: MLS.LeafIndex, old: MLS.CredentialPresentation,
			new: MLS.CredentialPresentation
		)?,
		removedLeaves: [MLS.LeafIndex], localLeaves: Set<MLS.LeafIndex>,
		removedLocal: Set<MLS.LeafIndex>,
		advance: (
			confirmedTranscriptHash: Data, context: MLS.GroupContext,
			epoch: MLS.KeySchedule.Epoch, confirmationTag: MLS.ConfirmationTag
		),
		tree: MLS.TreeKEM.RatchetTree<P.Slot>,
		memberViews: [MLS.LeafIndex: MLS.GroupEngine.LeafView<P.Slot>],
		newSecretKeysByLeaf: [MLS.LeafIndex: [UInt32: MLS.HpkeSecretKey]],
		_ provider: any MLS.CipherSuiteProvider
	) throws -> MLS.GroupEngine.ValidatedCommit<P> {
		let kinds = proposals.map { P.kind(of: $0.proposal) }
		let newContext = advance.context
		let newEpoch = advance.epoch
		let (newStore, newExporter) = try Self.makeEpochMessageState(
			context: newContext, senderDataSecret: newEpoch.senderDataSecret,
			encryptionSecret: newEpoch.encryptionSecret,
			applicationExportSecret: newEpoch.applicationExportSecret,
			memberViews: memberViews, leafCount: tree.leafCount)
		let newInterim = try MLS.Framing.interimTranscriptHash(
			provider, confirmed: advance.confirmedTranscriptHash,
			confirmationTag: advance.confirmationTag)
		let updateEffectChanges = updateChanges.map {
			(leaf: $0.leaf, old: $0.old.presentation, new: $0.new.presentation)
		}
		let appDataUpdates = kinds.compactMap { kind -> MLS.Extensions.AppDataUpdate? in
			if case .appDataUpdate(let update) = kind { return update }
			return nil
		}
		let customProposals = zip(proposals, kinds).compactMap {
			(entry, kind) -> (type: MLS.ProposalType, body: Data)? in
			if case .custom(let body) = kind {
				return (type: P.proposalType(of: entry.proposal), body: body)
			}
			return nil
		}
		let effects = MLS.GroupEngine.commitEffects(
			committer: committer,
			epochAdvanced: .epochAdvanced(
				from: context.epoch, to: newContext.epoch, committer: committer),
			added: added, updateChanges: updateEffectChanges,
			committerChange: committerChange, removedLeaves: removedLeaves,
			localMembershipLeaves: localLeaves, appDataUpdates: appDataUpdates,
			customProposals: customProposals)
		let delta = MLS.GroupEngine.EpochDelta<P>(
			base: context, baseMemberships: localLeaves,
			newContext: newContext, newTree: tree, newMemberViews: memberViews,
			newEpoch: MLS.EpochSecrets(retaining: newEpoch),
			newSecretKeysByLeaf: newSecretKeysByLeaf,
			newInterimTranscriptHash: newInterim,
			newMessageStore: newStore, newExporterTree: newExporter,
			newResumptionPsk: newEpoch.resumptionPsk,
			removedMemberships: removedLocal)
		return MLS.GroupEngine.ValidatedCommit(effects: effects, delta: delta)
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
