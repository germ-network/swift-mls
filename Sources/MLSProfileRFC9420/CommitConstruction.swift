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
}
