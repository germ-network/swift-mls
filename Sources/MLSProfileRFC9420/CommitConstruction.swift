import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSKeySchedule
import MLSTreeKEM
import MLSTreeMath
import SecretBytes

extension MLS.RFC9420.Group {
	/// The random inputs one commit consumes. A parameter struct rather
	/// than internal generation, following `beginCommitPath`'s precedent:
	/// the caller owns randomness, so construction is deterministic and
	/// testable byte-for-byte; `generate` is the production convenience.
	public struct CommitRandomness: Sendable {
		public var firstPathSecret: SecretBytes
		public var leafEncryptionSecretKey: MLS.HpkeSecretKey
		public var leafEncryptionPublicKey: MLS.HpkePublicKey

		public init(
			firstPathSecret: SecretBytes, leafEncryptionSecretKey: MLS.HpkeSecretKey,
			leafEncryptionPublicKey: MLS.HpkePublicKey
		) {
			self.firstPathSecret = firstPathSecret
			self.leafEncryptionSecretKey = leafEncryptionSecretKey
			self.leafEncryptionPublicKey = leafEncryptionPublicKey
		}

		public static func generate(_ provider: any MLS.CipherSuiteProvider) throws
			-> CommitRandomness
		{
			let (secretKey, publicKey) = try provider.hpkeGenerateKeyPair()
			return CommitRandomness(
				firstPathSecret: SecretBytes(randomByteCount: provider.hashSize),
				leafEncryptionSecretKey: secretKey,
				leafEncryptionPublicKey: publicKey)
		}
	}

	/// How `committing` frames the commit it produces. Private by default
	/// (RFC 9420 §6's steer toward `PrivateMessage`); the external interop
	/// harness opts into `.publicMessage` because the mlswg runner drives
	/// public handshakes.
	public enum HandshakeFraming: Sendable {
		case privateMessage
		case publicMessage
	}

	/// RFC 9420 §11: create a one-member group. `epochSecret` is §11's
	/// "fresh random value of size KDF.Nh" — the epoch secret *is* the
	/// random value (its joiner/welcome siblings do not exist at epoch 0,
	/// which is why this takes the `EpochFanOut` path rather than
	/// fabricating them through `advance`). `leafNode` is the creator's
	/// own `key_package`-sourced, already-signed leaf.
	///
	/// `lifetimeCheck` also applies to the creator leaf's lifetime. Nothing is
	/// sent here and §11 is silent on the creator leaf, so this is this
	/// implementation's choice, not §7.3's MUST: a group born from an expired
	/// leaf could not add anyone who checks it.
	public static func create(
		_ provider: any MLS.CipherSuiteProvider,
		groupID: Data,
		leafNode: MLS.RFC9420.LeafNode,
		leafSecretKey: MLS.HpkeSecretKey,
		extensions: [MLS.RFC9420.Extension] = [],
		epochSecret: SecretBytes,
		lifetimeCheck: MLS.RFC9420.LifetimeCheck
	) throws -> MLS.RFC9420.Group {
		// `create` never encodes the new context, so nothing else would catch a
		// repeated type here (§13.4); the leaf's own list is checked when it is
		// encoded below.
		try extensions.checkUniqueTypes()
		let tree = MLS.RFC9420.RatchetTree(singleLeaf: try leafNode.record)
		let context = MLS.RFC9420.GroupContext(
			version: .mls10, cipherSuite: provider.cipherSuite,
			groupID: groupID, epoch: 0,
			treeHash: try tree.treeHash(provider),
			confirmedTranscriptHash: Data(),
			extensions: extensions)
		// The creator's own leaf still goes through validation — a group
		// born from a leaf that would be rejected at every later join is
		// a group that cannot grow.
		try validateLeaves(
			tree, groupID: groupID, groupExtensions: extensions, provider)
		try tree.validateEncryptionKeys(provider)
		if let now = lifetimeCheck.unixSeconds {
			// `.treeWalk` accepts any leaf source, as `validateLeaves` above
			// does; this call contributes only the lifetime range.
			try leafNode.validatePolicy(
				.treeWalk, groupRequirements: try extensions.requiredCapabilities(),
				memberCredentialTypes: [leafNode.credential.credentialType],
				memberCapabilities: [leafNode.capabilities], currentTime: now)
		}

		let fanOut = try MLS.KeySchedule.fromEpochSecret(
			provider, epochSecret: epochSecret)
		let confirmationTag = try MLS.Framing.confirmationTag(
			provider, confirmationKey: fanOut.confirmationKey,
			confirmedTranscriptHash: Data())
		let interim = try MLS.Framing.interimTranscriptHash(
			provider, confirmed: Data(), confirmationTag: confirmationTag)

		var group = MLS.RFC9420.Group(
			context: context, tree: tree, interimTranscriptHash: interim,
			myLeafIndex: MLS.LeafIndex(value: 0),
			epoch: EpochSecrets(retaining: fanOut),
			secretKeys: [0: leafSecretKey],
			resumptionPsks: [0: fanOut.resumptionPsk])
		try group.installMessageSecrets(
			context: context, senderDataSecret: fanOut.senderDataSecret,
			encryptionSecret: fanOut.encryptionSecret,
			applicationExportSecret: fanOut.applicationExportSecret, tree: tree,
			provider)
		return group
	}

	/// RFC 9420 §12.4.1, start to finish: validate the list, apply the
	/// proposals, encap, sign, chain the transcript, advance the schedule,
	/// tag, seal — and generate the Welcome for any added members.
	///
	/// `lifetimeCheck` applies to the `key_package` leaf of every Add, the only
	/// sent leaves that carry a lifetime (see `LifetimeCheck` for the §7.3
	/// rule). For an Add carried in this commit that is §7.3's send-side MUST;
	/// for an Add this commit only references, checking it too is this
	/// implementation's choice, so drop a stored Add whose KeyPackage expired.
	/// Leaves already in the tree, including those a Welcome's ratchet tree
	/// carries, are not checked. It is required so every caller decides.
	///
	/// `includePath: false` requests §12.4's MAY-omit; it throws
	/// `pathRequired` when the list does not permit omission (empty
	/// commits and path-required proposal types MUST carry one).
	///
	/// Never mutates `self` (D17): it returns a `Transition<SentCommit>` — the
	/// `group` is the OLD epoch with the committer's own handshake generation
	/// consumed (a private commit spends it at seal, §12.4.1), which the caller
	/// **adopts and persists before transmitting** `SentCommit.message`, and the
	/// epoch advance is `SentCommit.pending`, applied once the Delivery Service
	/// affirms the commit. The eager `commit(...)` shim does both steps for
	/// callers that adopt immediately.
	public func committing(
		_ provider: any MLS.CipherSuiteProvider,
		proposals proposalList: [MLS.RFC9420.ProposalOrRef],
		proposalStore: MLS.RFC9420.ProposalStore = MLS.RFC9420.ProposalStore(),
		sign: MLS.RFC9420.SigningClosure,
		randomness: CommitRandomness,
		lifetimeCheck: MLS.RFC9420.LifetimeCheck,
		includePath: Bool = true,
		includeRatchetTreeExtension: Bool = true,
		framing: HandshakeFraming = .privateMessage,
		reuseGuard: MLS.Framing.ReuseGuard? = nil,
		paddingLength: Int = 0,
		psk: (MLS.RFC9420.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil },
		newIdentity: MLS.RFC9420.NewSigningIdentity? = nil
	) throws -> MLS.RFC9420.Transition<MLS.RFC9420.SentCommit> {
		// The bare entry commits as the sole membership; `committing(as:)` names it.
		try committing(
			committerIndex: try soleMembershipIndex(), provider,
			proposals: proposalList, proposalStore: proposalStore,
			sign: sign, randomness: randomness, lifetimeCheck: lifetimeCheck,
			includePath: includePath,
			includeRatchetTreeExtension: includeRatchetTreeExtension, framing: framing,
			reuseGuard: reuseGuard, paddingLength: paddingLength, psk: psk,
			newIdentity: newIdentity)
	}

	/// `signingKey:` sugar over the closure form above — a stateless key
	/// adapted to `MLS.RFC9420.SigningClosure` (ADR 0002). `newIdentity:` is
	/// legitimate here too for a credential-only rotation (M1, RFC 9420
	/// §5.3.1: same signature key, new credential) — the self-verify guard
	/// below is what rejects a signature-KEY rotation attempted through this
	/// single-key sugar.
	public func committing(
		_ provider: any MLS.CipherSuiteProvider,
		proposals proposalList: [MLS.RFC9420.ProposalOrRef],
		proposalStore: MLS.RFC9420.ProposalStore = MLS.RFC9420.ProposalStore(),
		signingKey: MLS.SignatureSecretKey,
		randomness: CommitRandomness,
		lifetimeCheck: MLS.RFC9420.LifetimeCheck,
		includePath: Bool = true,
		includeRatchetTreeExtension: Bool = true,
		framing: HandshakeFraming = .privateMessage,
		reuseGuard: MLS.Framing.ReuseGuard? = nil,
		paddingLength: Int = 0,
		psk: (MLS.RFC9420.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil },
		newIdentity: MLS.RFC9420.NewSigningIdentity? = nil
	) throws -> MLS.RFC9420.Transition<MLS.RFC9420.SentCommit> {
		try committing(
			provider, proposals: proposalList, proposalStore: proposalStore,
			sign: MLS.RFC9420.signingClosure(provider, signingKey),
			randomness: randomness, lifetimeCheck: lifetimeCheck,
			includePath: includePath,
			includeRatchetTreeExtension: includeRatchetTreeExtension, framing: framing,
			reuseGuard: reuseGuard, paddingLength: paddingLength, psk: psk,
			newIdentity: newIdentity)
	}

	/// The committer-scoped core. `committerIndex` names the local membership
	/// that authors this commit; the engine installs new-epoch keys for every
	/// other local membership by decapping the same path, so the returned
	/// delta covers all of them.
	func committing(
		committerIndex: Int,
		_ provider: any MLS.CipherSuiteProvider,
		proposals proposalList: [MLS.RFC9420.ProposalOrRef],
		proposalStore: MLS.RFC9420.ProposalStore = MLS.RFC9420.ProposalStore(),
		sign: MLS.RFC9420.SigningClosure,
		randomness: CommitRandomness,
		lifetimeCheck: MLS.RFC9420.LifetimeCheck,
		includePath: Bool = true,
		includeRatchetTreeExtension: Bool = true,
		framing: HandshakeFraming = .privateMessage,
		reuseGuard: MLS.Framing.ReuseGuard? = nil,
		paddingLength: Int = 0,
		psk: (MLS.RFC9420.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil },
		newIdentity: MLS.RFC9420.NewSigningIdentity? = nil
	) throws -> MLS.RFC9420.Transition<MLS.RFC9420.SentCommit> {
		let committerLeaf = memberships[committerIndex].leafIndex
		var resolved: [MLS.RFC9420.StoredProposal] = []
		for entry in proposalList {
			switch entry {
			case .proposal(let proposal):
				resolved.append(
					.init(
						proposal: proposal, sender: .member(committerLeaf),
						epoch: context.epoch, groupID: context.groupID))
			case .reference(let ref):
				guard let stored = proposalStore[ref] else {
					throw MLS.RFC9420.GroupError.unknownProposalReference
				}
				try requireCurrentContext(stored)
				resolved.append(stored)
			}
		}

		// Decoded on demand: the engine reports a missing sender leaf before
		// either closure runs.
		func senderLeaf() throws -> MLS.RFC9420.LeafNode {
			guard let record = tree.leaf(at: committerLeaf) else {
				throw MLS.RFC9420.GroupError.ownLeafNotFound
			}
			return try MLS.RFC9420.LeafNode(mlsEncoded: record.encoded)
		}

		var sealing:
			(
				framed: MLS.RFC9420.FramedContent,
				signedContent: MLS.Framing.SignedContent,
				signature: MLS.Signature
			)?

		let constructed = try core.state.constructedCommit(
			committer: committerLeaf,
			proposals: resolved.map { ($0.proposal, $0.sender) },
			pathRandomness: includePath
				? (
					randomness.firstPathSecret,
					randomness.leafEncryptionPublicKey,
					randomness.leafEncryptionSecretKey
				) : nil,
			requiresPath: newIdentity != nil,
			memberships: memberships,
			migratedUpdateSecrets: Self.migratedUpdateSecrets(resolved),
			psk: psk, currentTime: lifetimeCheck.unixSeconds, provider: provider,
			keyFor: { $1 },
			signLeaf: { parentHash, newTree, provisionalExtensions in
				let current = try senderLeaf()
				var newLeaf = MLS.RFC9420.LeafNode(
					encryptionKey: randomness.leafEncryptionPublicKey,
					signatureKey: newIdentity?.signatureKey
						?? current.signatureKey,
					credential: newIdentity?.credential ?? current.credential,
					capabilities: current.capabilities,
					source: .commit(parentHash: parentHash),
					extensions: current.extensions, signature: Data())
				if let newIdentity {
					// A rejected rotation never requests a `.leafNode` signature:
					// a stateful signer may not be able to un-consume one.
					var memberCapabilities: [MLS.RFC9420.Capabilities] = []
					var memberCredentialTypes: Set<MLS.RFC9420.CredentialType> =
						[]
					let others = try newTree.nonBlankLeaves()
						.filter { $0.0 != committerLeaf }
						.map {
							(
								$0.0,
								try MLS.RFC9420.LeafNode(
									mlsEncoded: $0.1.encoded)
							)
						}
					try newLeaf.validatePolicy(
						.commitUpdatePath,
						groupRequirements:
							try provisionalExtensions
							.requiredCapabilities(),
						memberCredentialTypes: Set(
							others.map {
								$0.1.credential.credentialType
							}),
						memberCapabilities: others.map { $0.1.capabilities }
					)
					// §12.4.2/§7.6: the rotated key must be unique in the
					// post-commit tree, which the proposal sweep cannot see
					// because this leaf does not exist yet.
					for (index, leaf) in others
					where leaf.signatureKey == newIdentity.signatureKey {
						throw MLS.RFC9420.GroupError.duplicateSignatureKey(
							leaf: index)
					}
				}
				newLeaf.signature = try MLS.sign(
					sign, role: .leafNode, label: "LeafNodeTBS",
					content: try newLeaf.toBeSigned(
						placement: .inGroup(
							groupID: context.groupID,
							leafIndex: committerLeaf)))
				return newLeaf
			},
			frame: { path in
				let commit = MLS.RFC9420.Commit(
					proposals: proposalList,
					path: try path.map {
						try MLS.RFC9420.UpdatePath(
							leafNode: $0.leaf, pathNodes: $0.nodes)
					})
				let framed = MLS.RFC9420.FramedContent(
					groupID: context.groupID, epoch: context.epoch,
					sender: .member(committerLeaf), authenticatedData: Data(),
					content: .commit(commit))
				let (signedContent, signature) =
					try framing == .publicMessage
					? MLS.RFC9420.signPublic(
						provider, content: framed, groupContext: context,
						sign: sign)
					: MLS.RFC9420.signPrivate(
						provider, content: framed, groupContext: context,
						sign: sign)
				// SC-1: the envelope verifies against the committer's pre-commit
				// leaf key, never a rotated one, as a receiver checks it.
				guard
					try MLS.verifyWithLabel(
						provider, publicKey: try senderLeaf().signatureKey,
						label: "FramedContentTBS",
						content: signedContent.toBeSigned(),
						signature: signature.data)
				else { throw MLS.CryptoError.signatureVerificationFailed }
				sealing = (framed, signedContent, signature)
				var signatureWriter = MLS.Writer()
				try signatureWriter.encode(signature)
				return try signedContent.confirmedTranscriptHashInput(
					encodedSignature: Data(signatureWriter.bytes))
			})

		let confirmationTag = constructed.confirmationTag
		let addedLeaves = constructed.addedLeaves
		let joinerSecret = constructed.joinerSecret
		let welcomeSecret = constructed.welcomeSecret
		let pathSecrets = constructed.pathSecrets
		let pending = MLS.RFC9420.PendingCommit(constructed.takeValidated())
		guard let (framed, signedContent, signature) = sealing else {
			throw MLS.CryptoError.signatureVerificationFailed
		}

		let welcome = try makeWelcome(
			provider, committer: committerLeaf, resolved: resolved,
			addedLeaves: addedLeaves, pathSecrets: pathSecrets,
			joinerSecret: joinerSecret, welcomeSecret: welcomeSecret,
			newTree: pending.newTree, newContext: pending.newContext,
			confirmationTag: confirmationTag, sign: sign,
			includeRatchetTreeExtension: includeRatchetTreeExtension)

		// Seal in the OLD epoch. A private commit spends the committer's own next
		// handshake generation there (§12.4.1); that consumption is recorded on
		// `sealed` — a copy of the pre-commit group — which the caller adopts and
		// persists BEFORE transmitting, so a crash-and-resend cannot reuse the
		// generation. A public commit consumes nothing (OLD membership key).
		var sealed = self
		let message: MLS.RFC9420.Message
		switch framing {
		case .publicMessage:
			message = .publicMessage(
				try MLS.RFC9420.sealPublic(
					provider, content: framed, signedContent: signedContent,
					signature: signature, confirmationTag: confirmationTag,
					membershipKey: epoch.membershipKey))
		case .privateMessage:
			message = .privateMessage(
				try sealed.sealHandshakeCommit(
					membershipIndex: committerIndex, provider,
					epoch: context.epoch, framed: framed,
					signature: signature, confirmationTag: confirmationTag,
					reuseGuard: reuseGuard
						?? MLS.Framing.ReuseGuard(provider.randomBytes(4)),
					paddingLength: paddingLength))
		}

		return MLS.RFC9420.Transition(
			group: sealed,
			output: MLS.RFC9420.SentCommit(
				message: message, welcome: welcome, pending: pending))
	}

	/// §12.4.1's Welcome tail: GroupInfo (signed, then sealed under the
	/// welcome key/nonce), and per added member a `GroupSecrets` carrying
	/// the joiner secret, the path secret at the least common ancestor
	/// with the committer, and the commit's PSK ids in proposal order —
	/// HPKE-sealed to the member's `init_key` with the *encrypted*
	/// GroupInfo as context (the splice-prevention binding `joining`'s
	/// decrypt side documents), which is why the GroupInfo must be sealed
	/// first.
	///
	/// GroupInfo signs via `sign`'s `.groupInfo` role, which — rotation or
	/// not — must answer with the POST-commit `newTree` leaf at `committer`'s
	/// own key: a joiner verifies GroupInfo against exactly that leaf
	/// (`Group.joining`). The self-verify right after signing (M2) catches a
	/// closure that mis-routes `.groupInfo` here before it ever wedges a joiner.
	private func makeWelcome(
		_ provider: any MLS.CipherSuiteProvider,
		committer: MLS.LeafIndex,
		resolved: [MLS.RFC9420.StoredProposal],
		addedLeaves: Set<MLS.LeafIndex>,
		pathSecrets: [MLS.LeafIndex: SecretBytes],
		joinerSecret: SecretBytes,
		welcomeSecret: SecretBytes,
		newTree: MLS.RFC9420.RatchetTree,
		newContext: MLS.RFC9420.GroupContext,
		confirmationTag: MLS.ConfirmationTag,
		sign: MLS.RFC9420.SigningClosure,
		includeRatchetTreeExtension: Bool
	) throws -> MLS.RFC9420.Welcome? {
		guard !addedLeaves.isEmpty else { return nil }

		var groupInfoExtensions: [MLS.RFC9420.Extension] = []
		if includeRatchetTreeExtension {
			groupInfoExtensions.append(
				.init(
					type: .init(.ratchetTree),
					data: try newTree.encodedRatchetTree()))
		}
		var groupInfo = MLS.RFC9420.GroupInfo(
			groupContext: newContext, extensions: groupInfoExtensions,
			confirmationTag: confirmationTag, signer: committer,
			signature: Data())
		groupInfo.signature = try MLS.sign(
			sign, role: .groupInfo, label: "GroupInfoTBS",
			content: try groupInfo.toBeSigned())
		guard let committerRecord = newTree.leaf(at: committer) else {
			throw MLS.RFC9420.GroupError.ownLeafNotFound
		}
		let committerLeafNode = try MLS.RFC9420.LeafNode(
			mlsEncoded: committerRecord.encoded)
		try groupInfo.verifySignature(
			provider, signatureKey: committerLeafNode.signatureKey)

		let (welcomeKey, welcomeNonce) = try MLS.KeySchedule.welcomeKeyNonce(
			provider, welcomeSecret: welcomeSecret)
		let encryptedGroupInfo = try provider.aeadSeal(
			key: welcomeKey, nonce: welcomeNonce, aad: nil,
			plaintext: try groupInfo.mlsEncoded())

		let pskIDs = resolved.compactMap { stored -> MLS.RFC9420.PreSharedKeyIdentifier? in
			guard case .preSharedKey(let id) = stored.proposal else { return nil }
			return id
		}

		var secrets: [MLS.RFC9420.EncryptedGroupSecrets] = []
		for stored in resolved {
			guard case .add(let keyPackage) = stored.proposal else { continue }
			// §12.4.3.1: the Welcome MUST cover every added member; an
			// unmatched one is a thrown invariant violation, never a skip.
			guard
				let addedIndex = addedLeaves.first(where: { index in
					(try? newTree.leaf(at: index)?.encoded
						== keyPackage.leafNode.mlsEncoded()) ?? false
				})
			else { throw MLS.RFC9420.GroupError.welcomeCoverageIncomplete }

			// `joiner_secret` stays in zeroizing storage until GroupSecrets
			// encodes it for the HPKE seal.
			let groupSecrets = MLS.RFC9420.GroupSecrets(
				joinerSecret: joinerSecret, pathSecret: pathSecrets[addedIndex],
				psks: pskIDs)
			let (enc, ciphertext) = try MLS.encryptWithLabel(
				provider, publicKey: keyPackage.initKey, label: "Welcome",
				context: encryptedGroupInfo,
				plaintext: try groupSecrets.mlsEncoded())
			secrets.append(
				.init(
					newMember: try keyPackage.reference(provider),
					encryptedGroupSecrets: .init(
						kemOutput: enc, ciphertext: ciphertext)))
		}

		return MLS.RFC9420.Welcome(
			cipherSuite: context.cipherSuite, secrets: secrets,
			encryptedGroupInfo: encryptedGroupInfo)
	}

	/// The committer-scoped core (slice 4a). `committerIndex` names the local
	/// membership that authors this commit; the OTHER local memberships receive
	/// the same commit by decapping its path (`installKeysForMembership`), so the
	/// returned delta installs new-epoch keys for every membership. All must agree
	/// on one `commit_secret` (`divergentCommitSecret` otherwise, a library bug on
	/// the send side — the committer built the path all of them decap).
	func legacyCommitting(
		committerIndex: Int,
		_ provider: any MLS.CipherSuiteProvider,
		proposals proposalList: [MLS.RFC9420.ProposalOrRef],
		proposalStore: MLS.RFC9420.ProposalStore = MLS.RFC9420.ProposalStore(),
		sign: MLS.RFC9420.SigningClosure,
		randomness: CommitRandomness,
		lifetimeCheck: MLS.RFC9420.LifetimeCheck,
		includePath: Bool = true,
		includeRatchetTreeExtension: Bool = true,
		framing: HandshakeFraming = .privateMessage,
		reuseGuard: MLS.Framing.ReuseGuard? = nil,
		paddingLength: Int = 0,
		psk: (MLS.RFC9420.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil },
		newIdentity: MLS.RFC9420.NewSigningIdentity? = nil
	) throws -> MLS.RFC9420.Transition<MLS.RFC9420.SentCommit> {
		let committerLeaf = memberships[committerIndex].leafIndex
		// Resolve, exactly as the receive side does.
		var resolved: [MLS.RFC9420.StoredProposal] = []
		for entry in proposalList {
			switch entry {
			case .proposal(let proposal):
				// Inline (by-value): framed in this commit, so this epoch.
				resolved.append(
					.init(
						proposal: proposal, sender: .member(committerLeaf),
						epoch: context.epoch, groupID: context.groupID))
			case .reference(let ref):
				guard let stored = proposalStore[ref] else {
					throw MLS.RFC9420.GroupError.unknownProposalReference
				}
				try requireCurrentContext(stored)
				resolved.append(stored)
			}
		}
		// Constructing what this project cannot process is refused
		// outright — the receive side documents both.
		guard
			!resolved.contains(where: {
				if case .reInit = $0.proposal { true } else { false }
			})
		else { throw MLS.RFC9420.GroupError.unsupportedReInit }
		guard
			!resolved.contains(where: {
				if case .externalInit = $0.proposal { true } else { false }
			})
		else { throw MLS.RFC9420.GroupError.externalInitInRegularCommit }
		// A `.custom` body is unparseable as intended at a default type (every
		// receiver takes the typed arm), and at any type a receiver decodes ONE
		// way — so a list mixing `.custom` and a typed arm at one code point
		// can't be read whole by any peer. Send-side only: from bytes, the
		// ambient makes the mix unrepresentable on receive.
		var typedTypes: Set<MLS.RFC9420.ProposalType> = []
		var customTypes: Set<MLS.RFC9420.ProposalType> = []
		for stored in resolved {
			if case .custom(let type, _) = stored.proposal {
				guard !MLS.defaultProposalTypes.contains(type) else {
					throw MLS.RFC9420.GroupError.customProposalUsesDefaultType(
						type)
				}
				customTypes.insert(type)
			} else {
				typedTypes.insert(stored.proposal.type)
			}
		}
		if let conflict = customTypes.intersection(typedTypes).min(by: {
			$0.rawValue < $1.rawValue
		}) {
			throw MLS.RFC9420.GroupError.customProposalConflictsWithTypedArm(conflict)
		}

		var provisionalExtensions = context.extensions
		for stored in resolved {
			if case .groupContextExtensions(let extensions) = stored.proposal {
				provisionalExtensions = extensions
			}
		}
		// Refusals that need no tree work come before any signature is requested.
		try provisionalExtensions.checkUniqueTypes()
		let nextEpoch = try context.nextEpoch()
		let updateChanges = try validateProposalList(
			resolved, committer: committerLeaf,
			provisionalExtensions: provisionalExtensions,
			currentTime: lifetimeCheck.unixSeconds,
			provider: provider)

		let pskIDs = resolved.compactMap { stored -> MLS.RFC9420.PreSharedKeyIdentifier? in
			guard case .preSharedKey(let id) = stored.proposal else { return nil }
			return id
		}
		let resolvedPsks = try pskIDs.map { id -> (encodedID: Data, psk: SecretBytes) in
			guard let secret = try resolvePsk(id, psk) else {
				throw MLS.RFC9420.GroupError.unresolvedPreSharedKey
			}
			return (try id.mlsEncoded(), secret)
		}

		// §12.4's sender-side rule is the same predicate the receive side
		// checks — the same expression, deliberately. A committer credential/
		// signature-key rotation is carried in the UpdatePath leaf, so it
		// forces a path too: without this, `committing(newIdentity:,
		// includePath: false)` would silently drop the rotation the caller
		// asked for.
		let pathRequired =
			newIdentity != nil
			|| resolved.isEmpty
			|| resolved.contains { stored in
				switch stored.proposal {
				case .update, .remove, .externalInit, .groupContextExtensions:
					true
				// §7.2.1 registers app_data_update as Path Required N — it touches
				// no leaf/tree key, so it never forces a path.
				case .add, .preSharedKey, .reInit, .appDataUpdate: false
				// Permissive by construction: §12.4 says "New proposal types MUST
				// state whether they require a path", but the library has no
				// registry entry for an opaque type, so it does not force one. A
				// consumer whose type is Path Required passes `includePath: true`
				// (the default) — and, on receive, checks for `.updated(committer)`
				// among the effects, since the receiver cannot enforce it either.
				case .custom: false
				}
			}
		if !includePath && pathRequired {
			throw MLS.RFC9420.GroupError.pathRequired
		}

		let applied = try applyProposals(resolved, committer: committerLeaf)
		var newTree = applied.tree

		// Slice 4b eviction, send side: a commit may remove one of THIS device's
		// OTHER local memberships. It is always PARTIAL — the committer cannot
		// remove itself (RFC 9420 §12.2, and `validateProposalList` rejects an
		// inline self-Remove), so the committer always survives. The removed
		// memberships are dropped from the delta's installs and reported as
		// `membershipRemoved`; `apply` removes them from the composite.
		let removedLeaves = resolved.compactMap { stored -> MLS.LeafIndex? in
			if case .remove(let leaf) = stored.proposal { return leaf }
			return nil
		}
		let localLeaves = Set(memberships.map(\.leafIndex))
		let removedLocal = localLeaves.intersection(removedLeaves)

		guard let senderRecord = tree.leaf(at: committerLeaf) else {
			throw MLS.RFC9420.GroupError.ownLeafNotFound
		}
		let senderLeaf = try MLS.RFC9420.LeafNode(mlsEncoded: senderRecord.encoded)

		var updatePath: MLS.RFC9420.UpdatePath?
		let commitSecret: SecretBytes
		var stage: MLS.TreeKEM.CommitPathStage?
		var unfilteredNodeIndices: [UInt32] = []
		// The context the path secrets are encrypted against — kept for the
		// other local memberships to decap the same path (slice 4a).
		var provisionalContextEncoded: Data?
		// The committer's own path-leaf refresh, for the credential effects (slice
		// 4b). The new leaf usually keeps the committer's credential and signature
		// key (an `updated`, encryption-key-only effect); `newIdentity` carries a
		// caller-authored rotation instead, which reports as `credentialReplaced`.
		// nil if pathless.
		var committerChange:
			(
				leaf: MLS.LeafIndex, old: MLS.RFC9420.CredentialPresentation,
				new: MLS.RFC9420.CredentialPresentation
			)?

		if includePath {
			// The filtered direct path on the post-apply tree — computed
			// before `beginCommitPath` and kept, because `CommitPathStage`
			// deliberately does not expose node indices. (Safe:
			// `beginCommitPath` only touches direct-path nodes, which
			// are not in any copath resolution, so the filtering is
			// stable across the call.)
			let directPath = MLS.TreeMath.directPath(
				from: 2 * committerLeaf.value, leafCount: newTree.leafCount)
			let filtered = try newTree.filteredDirectPath(from: committerLeaf)
			unfilteredNodeIndices = zip(directPath, filtered)
				.filter { !$0.1 }.map(\.0.path)

			let treeBeforePath = newTree
			let pathStage = try newTree.beginCommitPath(
				sender: committerLeaf,
				firstPathSecret: randomness.firstPathSecret, provider)

			// §12.4.2's two pre-merge key checks, run here as the receiver
			// runs them so a commit this library builds is one it accepts, and
			// before the leaf signature is requested.
			guard randomness.leafEncryptionPublicKey != senderLeaf.encryptionKey else {
				throw MLS.RFC9420.GroupError.updatePathReusesCommitterKey
			}
			try checkUpdatePathKeysAreFresh(
				[randomness.leafEncryptionPublicKey]
					+ unfilteredNodeIndices.compactMap {
						newTree.parent(at: $0)?.encryptionKey
					},
				in: treeBeforePath)
			// Library policy: validate the caller-supplied leaf key before signing.
			try provider.validateHpkePublicKey(randomness.leafEncryptionPublicKey)

			var newLeaf = MLS.RFC9420.LeafNode(
				encryptionKey: randomness.leafEncryptionPublicKey,
				signatureKey: newIdentity?.signatureKey ?? senderLeaf.signatureKey,
				credential: newIdentity?.credential ?? senderLeaf.credential,
				capabilities: senderLeaf.capabilities,
				source: .commit(parentHash: pathStage.leafParentHash),
				extensions: senderLeaf.extensions,
				signature: Data())

			if let newIdentity {
				// S1: policy + the uniqueness sweep run BEFORE signing, so a
				// rejected rotation never requests a `.leafNode` signature — a
				// ticket a stateful signer (ADR 0002) may not be able to
				// un-consume. The receive side validates every path leaf the
				// same way (`validatePolicy(.commitUpdatePath, ...)` in
				// `CommitProcessing.swift`); an honest caller authoring a
				// rotation gets the same scrutiny before it ever leaves.
				var pathMemberCapabilities: [MLS.RFC9420.Capabilities] = []
				var pathMemberCredentialTypes: Set<MLS.RFC9420.CredentialType> = []
				for (index, record) in newTree.nonBlankLeaves()
				where index != committerLeaf {
					let leaf = try MLS.RFC9420.LeafNode(
						mlsEncoded: record.encoded)
					pathMemberCapabilities.append(leaf.capabilities)
					pathMemberCredentialTypes.insert(
						leaf.credential.credentialType)
				}
				try newLeaf.validatePolicy(
					.commitUpdatePath,
					groupRequirements:
						try provisionalExtensions
						.requiredCapabilities(),
					memberCredentialTypes: pathMemberCredentialTypes,
					memberCapabilities: pathMemberCapabilities)
				// §12.4.2/§7.6 whole-tree signature-key uniqueness, from the
				// authoring side: `applyProposals`'s own sweep (Add/Update leaves)
				// already ran and cannot see this leaf, which doesn't exist until
				// `setLeaf` below -- so this is the send-side twin of the
				// receive-side sweep in `CommitProcessing.swift`, catching a
				// rotation into a key some other post-commit leaf already holds
				// before an honest caller ever wedges its own group.
				for (index, record) in newTree.nonBlankLeaves()
				where index != committerLeaf {
					let leaf = try MLS.RFC9420.LeafNode(
						mlsEncoded: record.encoded)
					guard leaf.signatureKey != newIdentity.signatureKey else {
						throw MLS.RFC9420.GroupError.duplicateSignatureKey(
							leaf: index)
					}
				}
			}

			newLeaf.signature = try MLS.sign(
				sign, role: .leafNode, label: "LeafNodeTBS",
				content: try newLeaf.toBeSigned(
					placement: .inGroup(
						groupID: context.groupID, leafIndex: committerLeaf))
			)
			// The new leaf carries its own `signatureKey` (`newIdentity`'s when
			// rotating, else the committer's current one), so verifying the
			// signature we just produced fails loudly when `sign` does not answer
			// `.leafNode` with that exact key -- a `signingKey:`/`as:` mismatch on
			// the no-rotation path (at N > 1 the two are independent parameters
			// that must agree); a `newIdentity` whose declared `signatureKey`
			// disagrees with the closure's actual `.leafNode` reply; or M1's
			// enforcement point: a signature-KEY rotation attempted through the
			// single-key `signingKey:` sugar, which answers every role with the
			// SAME old key while the leaf declares the new one. Either way,
			// catching it here keeps the composite from forking itself locally
			// against a commit every remote member would reject.
			try newLeaf.verifySignature(
				provider,
				placement: .inGroup(
					groupID: context.groupID, leafIndex: committerLeaf))
			try newTree.setLeaf(committerLeaf, to: newLeaf.record)
			committerChange = (
				leaf: committerLeaf,
				old: MLS.RFC9420.CredentialPresentation(
					credential: senderLeaf.credential,
					signatureKey: senderLeaf.signatureKey),
				new: MLS.RFC9420.CredentialPresentation(
					credential: newLeaf.credential,
					signatureKey: newLeaf.signatureKey)
			)

			// Provisional context: new epoch, post-merge tree hash, OLD
			// confirmed transcript hash, new extensions (§12.4.1).
			let provisionalContext = MLS.RFC9420.GroupContext(
				version: context.version, cipherSuite: context.cipherSuite,
				groupID: context.groupID, epoch: nextEpoch,
				treeHash: try newTree.treeHash(provider),
				confirmedTranscriptHash: context.confirmedTranscriptHash,
				extensions: provisionalExtensions)

			let encodedProvisional = try provisionalContext.mlsEncoded()
			provisionalContextEncoded = encodedProvisional
			let (pathNodes, derivedCommitSecret) = try newTree.finishCommitPath(
				pathStage, groupContext: encodedProvisional,
				excluding: applied.addedLeaves, keyFor: { $1 }, provider)
			updatePath = try MLS.RFC9420.UpdatePath(
				leafNode: newLeaf, pathNodes: pathNodes)
			commitSecret = derivedCommitSecret
			stage = pathStage
		} else {
			// RFC 9420 §12.4.1: a pathless commit's commit_secret is "the
			// all-zero vector of length KDF.Nh" — not random, but still held
			// the same way every other commit_secret is.
			commitSecret = try SecretBytes(
				bytes: Data(repeating: 0, count: provider.hashSize))
		}

		// No trailing-blank check on the send side: the tree is serialized
		// via `serializedNodeCount`, which trims trailing blanks by
		// construction, so a built tree can never produce a malformed wire
		// form. (It was a receive-side wire property; that check now lives on
		// the decoded array in `Group.joining`.)

		// Frame, sign under the OLD context, chain the transcript.
		let commit = MLS.RFC9420.Commit(proposals: proposalList, path: updatePath)
		let framed = MLS.RFC9420.FramedContent(
			groupID: context.groupID, epoch: context.epoch,
			sender: .member(committerLeaf), authenticatedData: Data(),
			content: .commit(commit))
		let (signedContent, signature) =
			try framing == .publicMessage
			? MLS.RFC9420.signPublic(
				provider, content: framed, groupContext: context, sign: sign)
			: MLS.RFC9420.signPrivate(
				provider, content: framed, groupContext: context, sign: sign)
		// SC-1: self-verify the commit envelope's signature against the
		// COMMITTER'S CURRENT leaf key -- the pre-commit sender leaf a receiver
		// checks `.framedContent` against (never the `newIdentity` leaf a
		// rotating path installs: that key is what `.leafNode`/`.groupInfo`
		// route to, and `.framedContent` never does). Catches a closure that
		// mis-routes `.framedContent` before ever sealing a commit every peer
		// would reject.
		guard
			try MLS.verifyWithLabel(
				provider, publicKey: senderLeaf.signatureKey,
				label: "FramedContentTBS",
				content: signedContent.toBeSigned(), signature: signature.data)
		else { throw MLS.CryptoError.signatureVerificationFailed }
		var signatureWriter = MLS.Writer()
		try signatureWriter.encode(signature)
		let confirmedTranscriptHash = try MLS.Framing.confirmedTranscriptHash(
			provider, interimBefore: interimTranscriptHash,
			input: try signedContent.confirmedTranscriptHashInput(
				encodedSignature: Data(signatureWriter.bytes)))

		let newContext = MLS.RFC9420.GroupContext(
			version: context.version, cipherSuite: context.cipherSuite,
			groupID: context.groupID, epoch: nextEpoch,
			treeHash: try newTree.treeHash(provider),
			confirmedTranscriptHash: confirmedTranscriptHash,
			extensions: provisionalExtensions)

		let pskSecret = try MLS.KeySchedule.pskSecret(provider, psks: resolvedPsks)
		let newEpoch = try MLS.KeySchedule.advance(
			provider, initSecret: epoch.initSecret, commitSecret: commitSecret,
			pskSecret: pskSecret, groupContext: try newContext.mlsEncoded())
		let confirmationTag = try MLS.Framing.confirmationTag(
			provider, confirmationKey: newEpoch.confirmationKey,
			confirmedTranscriptHash: confirmedTranscriptHash)

		// The committer's own post-commit private state.
		// `senderIndex` only when a path re-keyed the direct path -- the
		// receive side splits exactly this way. Passing it for a pathless
		// commit pruned the committer's own parent keys with nothing
		// re-adding them: the next far-subtree commit encrypts to a node
		// key the committer threw away, and the committer is locked out of
		// its own group permanently (`notAMember` at decap). The
		// self-interop gate missed it because no *other* member ever
		// committed a path after a pathless commit -- the stage-5 review's
		// three-member repro is now the regression test.
		var newSecretKeys = prunedSecretKeys(
			heldSecretKeys: memberships[committerIndex].secretKeys,
			ownLeaf: committerLeaf, blankedNodes: applied.blankedNodes,
			senderIndex: includePath ? committerLeaf : nil,
			leafCount: newTree.leafCount)
		if let stage {
			newSecretKeys[2 * committerLeaf.value] = randomness.leafEncryptionSecretKey
			for (node, key) in zip(unfilteredNodeIndices, stage.nodeSecretKeys) {
				newSecretKeys[node] = key
			}
		}

		// The committer built the path; every OTHER local membership receives the
		// same commit by decapping it (slice 4a) — exactly as a remote member
		// would in `validatedDelta`. Each must recover the committer's own
		// `commit_secret`; a mismatch is a construction bug (the committer built
		// what they decap), surfaced as `divergentCommitSecret` rather than
		// shipping disagreeing key material.
		var newSecretKeysByLeaf: [MLS.LeafIndex: [UInt32: MLS.HpkeSecretKey]] = [
			committerLeaf: newSecretKeys
		]
		let migratedUpdateSecrets = Self.migratedUpdateSecrets(resolved)
		for (index, membership) in memberships.enumerated()
		where index != committerIndex && !removedLocal.contains(membership.leafIndex) {
			if let path = updatePath, let contextEncoded = provisionalContextEncoded {
				let (keys, derived) = try installKeysForMembership(
					membership, path: path, provisionalTree: newTree,
					senderIndex: committerLeaf,
					provisionalContextEncoded: contextEncoded,
					blankedNodes: applied.blankedNodes,
					addedLeaves: applied.addedLeaves,
					migratedUpdateSecrets: migratedUpdateSecrets, provider)
				guard derived == commitSecret else {
					throw MLS.RFC9420.GroupError.divergentCommitSecret
				}
				newSecretKeysByLeaf[membership.leafIndex] = keys
			} else {
				// Pathless: the other memberships only shed keys for blanked nodes.
				newSecretKeysByLeaf[membership.leafIndex] = prunedSecretKeys(
					heldSecretKeys: membership.secretKeys,
					ownLeaf: membership.leafIndex,
					blankedNodes: applied.blankedNodes,
					senderIndex: nil, leafCount: newTree.leafCount)
			}
		}

		// Build the epoch DELTA (D17 §2/§4) — the send-side twin of
		// `validatedDelta`, never a successor group. The new-epoch message store
		// and exporter are built standalone; the old-epoch stores are NOT captured
		// (they come from the group at `apply`, which is what preserves any
		// consumption made while the commit is pending).
		let newInterim = try MLS.Framing.interimTranscriptHash(
			provider, confirmed: confirmedTranscriptHash,
			confirmationTag: confirmationTag)
		let (newStore, newExporter) = try Self.makeEpochMessageState(
			context: newContext, senderDataSecret: newEpoch.senderDataSecret,
			encryptionSecret: newEpoch.encryptionSecret,
			applicationExportSecret: newEpoch.applicationExportSecret,
			tree: newTree, provider)
		let effects = commitMembershipEffects(
			committer: committerLeaf,
			epochAdvanced: .epochAdvanced(
				from: context.epoch, to: newContext.epoch, committer: committerLeaf),
			added: applied.added, updateChanges: updateChanges,
			committerChange: committerChange, removedLeaves: removedLeaves,
			localMembershipLeaves: localLeaves,
			appDataUpdates: resolved.compactMap {
				if case .appDataUpdate(let update) = $0.proposal {
					update
				} else {
					nil
				}
			},
			customProposals: resolved.compactMap {
				if case .custom(let type, let body) = $0.proposal {
					(type: type, body: body)
				} else {
					nil
				}
			})
		let pending = MLS.RFC9420.PendingCommit(
			effects: effects, base: context, baseMemberships: localLeaves,
			newContext: newContext, newTree: newTree,
			newEpoch: EpochSecrets(retaining: newEpoch),
			newSecretKeysByLeaf: newSecretKeysByLeaf,
			newInterimTranscriptHash: newInterim,
			newMessageStore: newStore, newExporterTree: newExporter,
			newResumptionPsk: newEpoch.resumptionPsk,
			removedMemberships: removedLocal)

		let welcome = try legacyMakeWelcome(
			provider, committer: committerLeaf, resolved: resolved, applied: applied,
			stage: stage, newTree: newTree, newContext: newContext,
			confirmationTag: confirmationTag, newEpoch: newEpoch,
			pskIDs: pskIDs, sign: sign,
			includeRatchetTreeExtension: includeRatchetTreeExtension)

		// Seal in the OLD epoch. A private commit spends the committer's own next
		// handshake generation there (§12.4.1); that consumption is recorded on
		// `sealed` — a copy of the pre-commit group — which is the state the
		// caller adopts and persists BEFORE transmitting, so a crash-and-resend
		// cannot reuse the generation. A public commit consumes nothing
		// (OLD membership key, §12.4.1), so `sealed` is unchanged.
		var sealed = self
		let message: MLS.RFC9420.Message
		switch framing {
		case .publicMessage:
			message = .publicMessage(
				try MLS.RFC9420.sealPublic(
					provider, content: framed, signedContent: signedContent,
					signature: signature, confirmationTag: confirmationTag,
					membershipKey: epoch.membershipKey))
		case .privateMessage:
			// Sealed on the committing membership's own handshake ratchet (§12.4.1).
			message = .privateMessage(
				try sealed.sealHandshakeCommit(
					membershipIndex: committerIndex, provider,
					epoch: context.epoch,
					framed: framed,
					signature: signature, confirmationTag: confirmationTag,
					reuseGuard: reuseGuard
						?? MLS.Framing.ReuseGuard(provider.randomBytes(4)),
					paddingLength: paddingLength))
		}

		return MLS.RFC9420.Transition(
			group: sealed,
			output: MLS.RFC9420.SentCommit(
				message: message, welcome: welcome, pending: pending))
	}

	/// §12.4.1's Welcome tail: GroupInfo (signed, then sealed under the
	/// welcome key/nonce), and per added member a `GroupSecrets` carrying
	/// the joiner secret, the path secret at the least common ancestor
	/// with the committer, and the commit's PSK ids in proposal order —
	/// HPKE-sealed to the member's `init_key` with the *encrypted*
	/// GroupInfo as context (the splice-prevention binding `joining`'s
	/// decrypt side documents), which is why the GroupInfo must be sealed
	/// first.
	///
	/// GroupInfo signs via `sign`'s `.groupInfo` role, which — rotation or
	/// not — must answer with the POST-commit `newTree` leaf at `committer`'s
	/// own key: a joiner verifies GroupInfo against exactly that leaf
	/// (`Group.joining`), so on a rotating commit this MUST be the NEW key or
	/// every join from this Welcome fails signature verification. The
	/// self-verify right after signing (M2) catches a closure that
	/// mis-routes `.groupInfo` here before it ever wedges a joiner.
	func legacyMakeWelcome(
		_ provider: any MLS.CipherSuiteProvider,
		committer: MLS.LeafIndex,
		resolved: [MLS.RFC9420.StoredProposal],
		applied: AppliedProposals,
		stage: MLS.TreeKEM.CommitPathStage?,
		newTree: MLS.RFC9420.RatchetTree,
		newContext: MLS.RFC9420.GroupContext,
		confirmationTag: MLS.ConfirmationTag,
		newEpoch: MLS.KeySchedule.Epoch,
		pskIDs: [MLS.RFC9420.PreSharedKeyIdentifier],
		sign: MLS.RFC9420.SigningClosure,
		includeRatchetTreeExtension: Bool
	) throws -> MLS.RFC9420.Welcome? {
		guard !applied.addedLeaves.isEmpty else { return nil }

		var groupInfoExtensions: [MLS.RFC9420.Extension] = []
		if includeRatchetTreeExtension {
			groupInfoExtensions.append(
				.init(
					type: .init(.ratchetTree),
					data: try newTree.encodedRatchetTree()))
		}
		var groupInfo = MLS.RFC9420.GroupInfo(
			groupContext: newContext, extensions: groupInfoExtensions,
			confirmationTag: confirmationTag, signer: committer,
			signature: Data())
		groupInfo.signature = try MLS.sign(
			sign, role: .groupInfo, label: "GroupInfoTBS",
			content: try groupInfo.toBeSigned())
		// M2: verify against the POST-commit tree's own leaf for `signer` --
		// the same key `Group.joining` checks GroupInfo against -- so a
		// closure that mis-routes `.groupInfo` to the wrong key is caught at
		// authoring, not left to wedge every joiner using this Welcome.
		guard let committerRecord = newTree.leaf(at: committer) else {
			throw MLS.RFC9420.GroupError.ownLeafNotFound
		}
		let committerLeafNode = try MLS.RFC9420.LeafNode(
			mlsEncoded: committerRecord.encoded)
		try groupInfo.verifySignature(
			provider, signatureKey: committerLeafNode.signatureKey)

		let (welcomeKey, welcomeNonce) = try MLS.KeySchedule.welcomeKeyNonce(
			provider, welcomeSecret: newEpoch.welcomeSecret)
		let encryptedGroupInfo = try provider.aeadSeal(
			key: welcomeKey, nonce: welcomeNonce, aad: nil,
			plaintext: try groupInfo.mlsEncoded())

		let myPath = MLS.TreeMath.directPath(
			from: 2 * committer.value, leafCount: newTree.leafCount
		).map(\.path)

		var secrets: [MLS.RFC9420.EncryptedGroupSecrets] = []
		for stored in resolved {
			guard case .add(let keyPackage) = stored.proposal else { continue }
			// §12.4.3.1: "the set of Welcome messages produced in this
			// step MUST cover every new member added in the Commit" -- an
			// unmatched member is a thrown invariant violation, never a
			// silent skip.
			guard
				let addedIndex = applied.addedLeaves.first(where: { index in
					(try? newTree.leaf(at: index)?.encoded
						== keyPackage.leafNode.mlsEncoded()) ?? false
				})
			else { throw MLS.RFC9420.GroupError.welcomeCoverageIncomplete }

			// The path secret at the LCA of the committer and this new
			// member — nil for pathless commits, and nil when the LCA is
			// a filtered position (no secret was derived there).
			var pathSecret: SecretBytes?
			if let stage {
				let addedPath = Set(
					MLS.TreeMath.directPath(
						from: 2 * addedIndex.value,
						leafCount: newTree.leafCount
					).map(\.path))
				if let lca = myPath.first(where: addedPath.contains) {
					pathSecret = stage.pathSecret(atNode: lca)
				}
			}

			// `joiner_secret` stays in zeroizing storage here; GroupSecrets.encode
			// is where it custody-exits to the plaintext that is then HPKE-sealed
			// (the encoded, encrypted `GroupSecrets` is what leaves).
			let groupSecrets = MLS.RFC9420.GroupSecrets(
				joinerSecret: newEpoch.joinerSecret,
				pathSecret: pathSecret,
				psks: pskIDs)
			let (enc, ciphertext) = try MLS.encryptWithLabel(
				provider, publicKey: keyPackage.initKey, label: "Welcome",
				context: encryptedGroupInfo,
				plaintext: try groupSecrets.mlsEncoded())
			secrets.append(
				.init(
					newMember: try keyPackage.reference(provider),
					encryptedGroupSecrets: .init(
						kemOutput: enc, ciphertext: ciphertext)))
		}

		return MLS.RFC9420.Welcome(
			cipherSuite: context.cipherSuite, secrets: secrets,
			encryptedGroupInfo: encryptedGroupInfo)
	}
}
