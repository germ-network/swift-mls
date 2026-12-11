import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes

extension MLS.GroupEngine {
	/// A commit the engine built: its effects and epoch delta, plus what the
	/// profile needs to seal it and write the Welcome. Read the copyable
	/// fields first, then `takeValidated()`.
	package struct ConstructedCommit<P: GroupProjection>: ~Copyable {
		package let confirmationTag: MLS.ConfirmationTag
		/// The leaves an Add filled, which the Welcome must cover.
		package let addedLeaves: Set<MLS.LeafIndex>
		package let joinerSecret: SecretBytes
		package let welcomeSecret: SecretBytes
		/// RFC 9420 §12.4.3.1: per added leaf, the path secret at its lowest
		/// common ancestor with the committer. Absent when the commit has no
		/// path or that ancestor is filtered.
		package let pathSecrets: [MLS.LeafIndex: SecretBytes]
		package let validated: ValidatedCommit<P>

		package init(
			confirmationTag: MLS.ConfirmationTag, addedLeaves: Set<MLS.LeafIndex>,
			joinerSecret: SecretBytes, welcomeSecret: SecretBytes,
			pathSecrets: [MLS.LeafIndex: SecretBytes],
			validated: consuming ValidatedCommit<P>
		) {
			self.confirmationTag = confirmationTag
			self.addedLeaves = addedLeaves
			self.joinerSecret = joinerSecret
			self.welcomeSecret = welcomeSecret
			self.pathSecrets = pathSecrets
			self.validated = validated
		}

		/// Consume the constructed commit and hand back its effects and delta,
		/// as `ValidatedCommit.takeDelta()` does across a module boundary.
		package consuming func takeValidated() -> ValidatedCommit<P> {
			validated
		}
	}
}

extension MLS.GroupEngine {
	/// Which tree hash the provisional GroupContext carries when it is the
	/// HPKE context for a commit's path secrets (RFC 9420 §7.6, §12.4.1).
	package enum PathEncryptionContext: Sendable, Equatable {
		/// RFC 9420 §12.4.1: the tree hash of the new tree, the committer's
		/// new leaf included, so the leaf is signed before the path is
		/// encrypted.
		case rfc9420
		/// The new tree with the committer's leaf hashed as blank (RFC 9420
		/// §7.8), so the path is encrypted before the leaf is signed and the
		/// leaf can bind the ciphertexts (draft-robert-mls-slim-01 §9.4). This
		/// package's experimental choice, not RFC 9420's or the draft's.
		case committerLeafBlank
	}
}

extension MLS.GroupEngine.Core {
	/// RFC 9420 §12.4 for the committer, from proposal validation to the new
	/// epoch. Never mutates `self` or `memberships`.
	///
	/// The profile keeps everything bound to its wire form and signer:
	/// - `signLeaf` builds and signs the committer's path leaf. It is called
	///   after the leaf's parent hash is fixed and the path keys pass the
	///   reuse, freshness and validity checks, and only then. Its arguments
	///   are the leaf's parent hash, the post-proposal tree with the new path
	///   installed, the provisional extensions, and the encrypted path: nil
	///   when `P.pathEncryptionContext` is `.rfc9420`, which signs the leaf
	///   before encrypting, and the path's nodes with resolved HPKE keys
	///   under `.committerLeafBlank`.
	/// - `frame` frames and signs the commit for the path it is given (nil
	///   when pathless) and returns the confirmed-transcript-hash input bytes.
	///   The path's node keys are resolved HPKE public keys.
	/// - `keyFor` resolves a copath recipient's slot to its HPKE key; any key
	///   resolved there is validated by the profile.
	///
	/// `pathRandomness` is the caller's randomness for the UpdatePath; nil
	/// builds a pathless commit. `requiresPath` forces one for a reason only
	/// the profile knows. `committer` must be one of `memberships`
	/// (`membershipMismatch` otherwise).
	package func constructedCommit(
		committer: MLS.LeafIndex,
		proposals: [(proposal: P.Proposal, sender: MLS.Sender)],
		pathRandomness: (
			firstPathSecret: SecretBytes, leafKey: MLS.HpkePublicKey,
			leafSecretKey: MLS.HpkeSecretKey
		)?,
		requiresPath: Bool,
		memberships: [MLS.Membership],
		migratedUpdateSecrets: [MLS.HpkePublicKey: MLS.HpkeSecretKey],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes?,
		currentTime: UInt64?,
		provider: any MLS.CipherSuiteProvider,
		keyFor: (_ node: UInt32, _ slot: P.Slot) -> MLS.HpkePublicKey?,
		signLeaf: (
			_ parentHash: Data, _ tree: MLS.TreeKEM.RatchetTree<P.Slot>,
			_ provisionalExtensions: [MLS.Extension],
			_ encryptedPath: [MLS.TreeKEM.PathNode<MLS.HpkePublicKey>]?
		) throws -> P.Leaf,
		frame: (
			_ path: (leaf: P.Leaf, nodes: [MLS.TreeKEM.PathNode<MLS.HpkePublicKey>])?
		) throws -> Data
	) throws -> MLS.GroupEngine.ConstructedCommit<P> {
		guard
			let committerMembership = memberships.first(where: {
				$0.leafIndex == committer
			})
		else { throw MLS.GroupError.membershipMismatch }
		let kinds = proposals.map { P.kind(of: $0.proposal) }

		// Constructing what this project cannot process is refused before any
		// tree work or signature.
		guard !kinds.contains(where: { if case .reInit = $0 { true } else { false } })
		else { throw MLS.GroupError.unsupportedReInit }
		guard
			!kinds.contains(where: {
				if case .externalInit = $0 { true } else { false }
			})
		else { throw MLS.GroupError.externalInitInRegularCommit }
		// A `.custom` body is unparseable as intended at a default type, and a
		// list mixing `.custom` and a typed proposal at one code point can't be
		// read whole by any peer.
		var typedTypes: Set<MLS.ProposalType> = []
		var customTypes: Set<MLS.ProposalType> = []
		for (entry, kind) in zip(proposals, kinds) {
			let type = P.proposalType(of: entry.proposal)
			if case .custom = kind {
				guard !MLS.defaultProposalTypes.contains(type) else {
					throw MLS.GroupError.customProposalUsesDefaultType(type)
				}
				customTypes.insert(type)
			} else {
				typedTypes.insert(type)
			}
		}
		if let conflict = customTypes.intersection(typedTypes).min(by: {
			$0.rawValue < $1.rawValue
		}) {
			throw MLS.GroupError.customProposalConflictsWithTypedArm(conflict)
		}

		let provisionalExtensions = provisionalExtensions(applying: kinds)
		try provisionalExtensions.checkUniqueTypes()
		_ = try context.nextEpoch()
		let updateChanges = try P.validateProposalList(
			proposals, committer: committer, tree: tree, memberViews: memberViews,
			groupContext: context,
			groupRequirements: try MLS.GroupEngine.requiredCapabilities(
				in: provisionalExtensions),
			currentTime: currentTime, provider: provider)

		let resolvedPsks = try resolvedPsks(for: kinds, external: psk)

		// §12.4 / §17.4: the four-type registry rule, as receive applies it.
		let pathRequired =
			requiresPath || kinds.isEmpty
			|| kinds.contains { kind in
				switch kind {
				case .update, .remove, .externalInit, .groupContextExtensions: true
				case .add, .preSharedKey, .reInit, .appDataUpdate, .custom: false
				}
			}
		if pathRequired && pathRandomness == nil {
			throw MLS.GroupError.pathRequired
		}

		let applied = try P.applyProposals(
			proposals, committer: committer, to: tree, memberViews: memberViews)
		var newTree = applied.tree
		var newMemberViews = applied.memberViews
		let addedLeaves = Set(applied.added.map(\.leaf))
		let removedLeaves = kinds.compactMap { kind -> MLS.LeafIndex? in
			if case .remove(let leaf) = kind { return leaf }
			return nil
		}
		let localLeaves = Set(memberships.map(\.leafIndex))
		let removedLocal = localLeaves.intersection(removedLeaves)

		guard let senderLeaf = memberViews[committer] else {
			throw MLS.GroupError.ownLeafNotFound
		}

		var committerChange:
			(
				leaf: MLS.LeafIndex, old: MLS.CredentialPresentation,
				new: MLS.CredentialPresentation
			)?
		var stage: MLS.TreeKEM.CommitPathStage?
		var unfilteredNodeIndices: [UInt32] = []
		var pathOutput: (leaf: P.Leaf, nodes: [MLS.TreeKEM.PathNode<P.Slot>])?
		var framedPath: (leaf: P.Leaf, nodes: [MLS.TreeKEM.PathNode<MLS.HpkePublicKey>])?
		var provisionalContextEncoded = Data()
		let commitSecret: SecretBytes

		if let randomness = pathRandomness {
			let directPath = MLS.TreeMath.directPath(
				from: 2 * committer.value, leafCount: newTree.leafCount)
			let filtered = try newTree.filteredDirectPath(from: committer)
			unfilteredNodeIndices = zip(directPath, filtered)
				.filter { !$0.1 }.map(\.0.path)

			let treeBeforePath = newTree
			let pathStage = try newTree.beginCommitPath(
				sender: committer, firstPathSecret: randomness.firstPathSecret,
				provider)

			// §12.4.2's pre-merge key checks, as receive runs them, before the
			// leaf signature is requested.
			let leafSlot = try P.Slot.commitment(to: randomness.leafKey, provider)
			guard leafSlot != senderLeaf.encryptionKey else {
				throw MLS.GroupError.updatePathReusesCommitterKey
			}
			try MLS.GroupEngine.checkUpdatePathKeysAreFresh(
				[leafSlot]
					+ unfilteredNodeIndices.compactMap {
						newTree.parent(at: $0)?.encryptionKey
					}, in: treeBeforePath)
			try provider.validateHpkePublicKey(randomness.leafKey)

			// Encrypts the path to the context `blankLeaf` selects over the
			// tree as it stands.
			func encryptedPath(blankLeaf: MLS.LeafIndex?) throws -> (
				nodes: [MLS.TreeKEM.PathNode<P.Slot>],
				framed: [MLS.TreeKEM.PathNode<MLS.HpkePublicKey>],
				commitSecret: SecretBytes, context: Data
			) {
				let encodedContext = try provisionalContext(
					tree: newTree, extensions: provisionalExtensions,
					blankLeaf: blankLeaf, provider
				).mlsEncoded()
				let (pathNodes, derivedCommitSecret) = try newTree.finishCommitPath(
					pathStage, groupContext: encodedContext,
					excluding: addedLeaves, keyFor: keyFor, provider)
				guard pathStage.nodePublicKeys.count == pathNodes.count else {
					throw MLS.TreeKEM.TreeError.publicKeyMismatch
				}
				let framedNodes = try zip(pathNodes, pathStage.nodePublicKeys).map {
					node, key in
					guard
						try P.Slot.commitment(to: key, provider)
							== node.encryptionKey
					else {
						throw MLS.TreeKEM.TreeError.publicKeyMismatch
					}
					return MLS.TreeKEM.PathNode(
						encryptionKey: key,
						encryptedPathSecrets: node.encryptedPathSecrets)
				}
				return (pathNodes, framedNodes, derivedCommitSecret, encodedContext)
			}

			func installed(_ newLeaf: P.Leaf) throws {
				try P.verifyLeaf(
					newLeaf, groupID: context.groupID, leafIndex: committer,
					provider: provider)
				let (newLeafRecord, newLeafRecordView) = try P.storage(for: newLeaf)
				try newTree.setLeaf(committer, to: newLeafRecord)
				newMemberViews[committer] = newLeafRecordView
				committerChange = (
					leaf: committer, old: senderLeaf.presentation,
					new: P.view(of: newLeaf).presentation
				)
			}

			let newLeaf: P.Leaf
			let encrypted:
				(
					nodes: [MLS.TreeKEM.PathNode<P.Slot>],
					framed: [MLS.TreeKEM.PathNode<MLS.HpkePublicKey>],
					commitSecret: SecretBytes, context: Data
				)
			switch P.pathEncryptionContext {
			case .rfc9420:
				newLeaf = try signLeaf(
					pathStage.leafParentHash, newTree, provisionalExtensions,
					nil)
				try installed(newLeaf)
				encrypted = try encryptedPath(blankLeaf: nil)
			case .committerLeafBlank:
				encrypted = try encryptedPath(blankLeaf: committer)
				newLeaf = try signLeaf(
					pathStage.leafParentHash, newTree, provisionalExtensions,
					encrypted.framed)
				try installed(newLeaf)
			}
			provisionalContextEncoded = encrypted.context
			pathOutput = (newLeaf, encrypted.nodes)
			framedPath = (newLeaf, encrypted.framed)
			commitSecret = encrypted.commitSecret
			stage = pathStage
		} else {
			commitSecret = try SecretBytes(
				bytes: Data(repeating: 0, count: provider.hashSize))
		}

		let transcriptHashInput = try frame(framedPath)
		let advance = try advanced(
			transcriptHashInput: transcriptHashInput, tree: newTree,
			extensions: provisionalExtensions, commitSecret: commitSecret,
			resolvedPsks: resolvedPsks, provider)

		// The committer's own keys: `senderIndex` only when a path re-keyed
		// the direct path, since pruning it otherwise would lock the committer
		// out of its own group.
		var committerKeys = MLS.GroupEngine.prunedSecretKeys(
			heldSecretKeys: committerMembership.secretKeys, ownLeaf: committer,
			blankedNodes: applied.blankedNodes,
			senderIndex: pathRandomness == nil ? nil : committer,
			leafCount: newTree.leafCount)
		if let stage, let randomness = pathRandomness {
			committerKeys[2 * committer.value] = randomness.leafSecretKey
			for (node, key) in zip(unfilteredNodeIndices, stage.nodeSecretKeys) {
				committerKeys[node] = key
			}
		}
		var newSecretKeysByLeaf = [committer: committerKeys]

		// Every other surviving local membership receives the commit by
		// decapping it, and must land on the committer's commit secret.
		let siblings = memberships.filter {
			$0.leafIndex != committer && !removedLocal.contains($0.leafIndex)
		}
		if let pathOutput {
			let (keysByLeaf, _) = try decappedMemberships(
				siblings, expecting: commitSecret, pathNodes: pathOutput.nodes,
				provisionalTree: newTree, committer: committer,
				provisionalContextEncoded: provisionalContextEncoded,
				blankedNodes: applied.blankedNodes, addedLeaves: addedLeaves,
				migratedUpdateSecrets: migratedUpdateSecrets, provider: provider)
			newSecretKeysByLeaf.merge(keysByLeaf) { first, _ in first }
		} else {
			newSecretKeysByLeaf.merge(
				prunedMemberships(
					siblings, blankedNodes: applied.blankedNodes,
					leafCount: newTree.leafCount)
			) { first, _ in first }
		}

		var pathSecrets: [MLS.LeafIndex: SecretBytes] = [:]
		if let stage {
			let committerPath = MLS.TreeMath.directPath(
				from: 2 * committer.value, leafCount: newTree.leafCount
			).map(\.path)
			for leaf in addedLeaves {
				let addedPath = Set(
					MLS.TreeMath.directPath(
						from: 2 * leaf.value, leafCount: newTree.leafCount
					).map(\.path))
				if let lca = committerPath.first(where: addedPath.contains),
					let secret = stage.pathSecret(atNode: lca)
				{
					pathSecrets[leaf] = secret
				}
			}
		}

		let validated = try completedCommit(
			committer: committer, proposals: proposals, updateChanges: updateChanges,
			added: applied.added.map {
				(leaf: $0.leaf, presentation: $0.view.presentation)
			},
			committerChange: committerChange, removedLeaves: removedLeaves,
			localLeaves: localLeaves, removedLocal: removedLocal, advance: advance,
			tree: newTree, memberViews: newMemberViews,
			newSecretKeysByLeaf: newSecretKeysByLeaf, provider)
		return MLS.GroupEngine.ConstructedCommit(
			confirmationTag: advance.confirmationTag, addedLeaves: addedLeaves,
			joinerSecret: advance.epoch.joinerSecret,
			welcomeSecret: advance.epoch.welcomeSecret, pathSecrets: pathSecrets,
			validated: validated)
	}
}
