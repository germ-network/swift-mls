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

extension MLS.Slim.Group {
	/// Builds and frames a commit over `proposals`.
	///
	/// - `proposals` are by value or by reference; each reference must name a
	///   proposal in `verifiedProposals` framed in this group and epoch
	///   (`referencedProposalWrongEpoch` / `wrongGroup` otherwise). `carrier` holds the objects the
	///   by-value proposals reference (for example an Add's KeyPackage carrier).
	/// - `randomness` nil sends a commit without a path, which throws
	///   `pathRequired` when the proposal list requires one.
	/// - `newIdentity` rotates this member's credential and signature key in
	///   the path's leaf; `sign` is asked for the leaf signature under the new
	///   key and the framing signature under the current one.
	/// - The framing signature is always present: a `signature_ref` whose bytes
	///   go in the returned carrier for `.clear`, inline for `.encrypted`.
	/// - A commit that adds members returns a ``MLS/Slim/SentWelcome`` shaped
	///   as `welcome` presents it (-01 §8). Each recipient's HPKE key (init
	///   key, or leaf key for a `leaf_node_index` recipient) must resolve: a
	///   missing one throws ``MLS/Slim/UnresolvedReferences`` before `sign` is
	///   asked for anything, after the proposals' own objects resolve.
	/// - `sign` is also asked for the GroupInfo signature (`.groupInfo`),
	///   which must verify under the committer's key in the new tree: the new
	///   key when `newIdentity` rotates it. Otherwise the call throws.
	///
	/// The group stays in the old epoch. A private commit spends one of its
	/// handshake generations, so persist it before transmitting; a public
	/// commit, or a throw, leaves it unchanged. The epoch advance is
	/// `SentCommit.pending`. `sign` and `psk` run while the group is being
	/// modified, so they must not access it.
	///
	/// A copath key this member does not hold throws
	/// ``MLS/Slim/UnresolvedReferences`` naming it; `sign` may already have
	/// been asked for the path leaf's signature by then. `psk` may be called more than once for a PSK
	/// proposal, so it must return the same secret each time. Defaulted
	/// parameters precede `sign` and `randomness`, following the RFC 9420
	/// profile's `commit`.
	public mutating func commit(
		_ provider: any MLS.CipherSuiteProvider,
		proposals: [MLS.Slim.ProposalOrRef] = [],
		verifiedProposals: [MLS.Slim.VerifiedProposal] = [],
		carrier: MLS.Slim.LargeObjectCarrier = .init(),
		sign: MLS.SigningClosure,
		randomness: MLS.Slim.CommitRandomness?,
		lifetimeCheck: MLS.LifetimeCheck,
		framing: MLS.Slim.Envelope = .encrypted,
		welcome: MLS.Slim.WelcomePresentation = .encrypted,
		reuseGuard: MLS.Framing.ReuseGuard? = nil,
		paddingLength: Int = 0,
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil },
		newIdentity: MLS.NewSigningIdentity? = nil
	) throws -> MLS.Slim.SentCommit {
		typealias Slim = MLS.Slim
		let me = myLeafIndex
		guard let current = core.memberViews[me] else {
			throw MLS.GroupError.ownLeafNotFound
		}
		let resolver = try resolver(carrier: carrier, using: provider)
		let resolved = try resolvedProposals(
			proposals, sender: me, verifiedProposals: verifiedProposals,
			from: resolver, using: provider)
		try Self.requireSlimMLS(resolved.map(\.proposal))
		let recipients = try Self.welcomeRecipients(
			of: resolved.map(\.proposal), for: welcome)
		var learnedKeys = Dictionary(
			resolved.compactMap { $0.proposal.leaf?.keyEntry }
		) { first, _ in first }
		var learnedSignatures = Dictionary(
			resolved.compactMap { $0.proposal.leaf?.signatureEntry }
		) { first, _ in first }
		let known = keys.merging(learnedKeys) { first, _ in first }

		var outgoing = carrier
		var missing: Set<Slim.ReferenceID> = []
		var sealing:
			(
				framed: Slim.FramedContent,
				signedContent: MLS.Framing.SignedContent,
				signature: Slim.Signature
			)?
		let constructed: MLS.GroupEngine.ConstructedCommit<Slim.EngineProjection>
		do {
			constructed = try core.constructedCommit(
				committer: me, proposals: resolved.map { ($0.proposal, $0.sender) },
				pathRandomness: randomness.map {
					(
						$0.firstPathSecret, $0.leafEncryptionPublicKey,
						$0.leafEncryptionSecretKey
					)
				},
				requiresPath: newIdentity != nil, memberships: [membership],
				migratedUpdateSecrets: [:], psk: psk,
				currentTime: lifetimeCheck.unixSeconds, provider: provider,
				keyFor: { _, slot in
					if let key = known[slot] { return key }
					missing.insert(Slim.ReferenceID(slot))
					return nil
				},
				signLeaf: { parentHash, newTree, provisionalExtensions in
					guard let randomness else {
						throw MLS.GroupError.pathRequired
					}
					let signatureKey =
						newIdentity?.signatureKey ?? current.signatureKey
					let credential =
						newIdentity?.credential ?? current.credential
					let tbs = try Slim.LeafNodeTBS(
						encryptionKeyRef: .compute(
							for: randomness.leafEncryptionPublicKey,
							using: provider),
						signatureKeyRef: .compute(
							for: signatureKey, using: provider),
						credentialRef: .compute(
							for: credential, using: provider),
						capabilities: current.capabilities,
						source: .commit(parentHash: parentHash),
						extensions: current.extensions,
						placement: .inGroup(
							groupID: context.groupID, leafIndex: me))
					if let newIdentity {
						try checkRotation(
							newIdentity, tbs: tbs, proposals: resolved,
							extensions: provisionalExtensions)
					}
					let (leaf, objects) = try signedLeaf(
						tbs,
						encryptionKey: randomness.leafEncryptionPublicKey,
						signatureKey: signatureKey, credential: credential,
						sign: sign, provider)
					outgoing.merge(objects)
					learnedKeys[leaf.leafNode.encryptionKeyRef] =
						randomness.leafEncryptionPublicKey
					learnedSignatures[leaf.leafNode.signatureRef] =
						leaf.signature
					return leaf
				},
				frame: { path in
					let updatePath = try path.map {
						try Self.updatePath(
							leaf: $0.leaf.leafNode, nodes: $0.nodes,
							provider,
							carrier: &outgoing, keys: &learnedKeys)
					}
					let framed = Slim.FramedContent(
						groupID: context.groupID, epoch: context.epoch,
						sender: .member(me), authenticatedData: Data(),
						content: .commit(
							Slim.Commit(
								proposals: proposals,
								path: updatePath)))
					let (signedContent, signature) = try signedFraming(
						framed, wireFormat: framing.wireFormat,
						key: current.signatureKey,
						sign: sign, provider)
					sealing = (framed, signedContent, signature)
					return try Slim.AuthenticatedContent(
						wireFormat: framing.wireFormat, content: framed,
						auth: Slim.FramedContentAuthData(
							signature: .signature(signature),
							confirmationTag: nil)
					).confirmedTranscriptHashInput()
				})
		} catch MLS.TreeKEM.TreeError.unresolvedEncryptionKeys where !missing.isEmpty {
			throw Slim.UnresolvedReferences(missing: missing)
		}
		guard let (framed, signedContent, signature) = sealing else {
			preconditionFailure("the engine frames every commit it constructs")
		}

		let confirmationTag = constructed.confirmationTag
		let welcomeInputs = Slim.PendingCommit.WelcomeInputs(
			joinerSecret: constructed.joinerSecret,
			welcomeSecret: constructed.welcomeSecret,
			pskSecret: try pskSecret(of: resolved.map(\.proposal), psk: psk, provider),
			addedLeaves: constructed.addedLeaves, pathSecrets: constructed.pathSecrets)
		let pending = Slim.PendingCommit(
			constructed.takeValidated(), learnedKeys: learnedKeys,
			learnedSignatures: learnedSignatures, welcomeInputs: welcomeInputs,
			confirmationTag: confirmationTag)

		let sentWelcome = try pending.welcome(
			for: recipients,
			pskIDs: resolved.compactMap {
				if case .preSharedKey(let id) = $0.proposal { id } else { nil }
			}, presentation: welcome, committer: me, sign: sign, provider)

		let (message, _, sealed) = try framedMessage(
			framed, signedContent: signedContent, signature: signature,
			confirmationTag: confirmationTag, framing: framing, reuseGuard: reuseGuard,
			paddingLength: paddingLength, carrier: &outgoing, provider)
		self = sealed
		return Slim.SentCommit(
			message: message, carrier: outgoing, welcome: sentWelcome,
			pending: pending)
	}

	/// Frames `proposal` from this member. A private proposal spends one of the
	/// group's handshake generations, so persist the group before transmitting;
	/// a public proposal, or a throw, leaves it unchanged. `sign` must not
	/// access the group.
	///
	/// An Update goes through ``proposeUpdate(_:encryptionKey:sign:framing:reuseGuard:paddingLength:newIdentity:)``,
	/// which keeps its secret key; `.update`, and a custom proposal the group's
	/// classifier maps to an update, throw `migratedUpdateHasNoPendingSecret`
	/// (no retained secret for the leaf), `.reInit` throws `unsupportedReInit`
	/// and `.externalInit` throws `externalInitInRegularCommit`.
	public mutating func propose(
		_ provider: any MLS.CipherSuiteProvider,
		_ proposal: MLS.Slim.Proposal,
		carrier: MLS.Slim.LargeObjectCarrier = .init(),
		sign: MLS.SigningClosure,
		framing: MLS.Slim.Envelope = .encrypted,
		reuseGuard: MLS.Framing.ReuseGuard? = nil,
		paddingLength: Int = 0
	) throws -> MLS.Slim.SentProposal {
		switch proposal {
		case .update: throw MLS.GroupError.migratedUpdateHasNoPendingSecret
		case .reInit: throw MLS.GroupError.unsupportedReInit
		case .externalInit: throw MLS.GroupError.externalInitInRegularCommit
		default: break
		}
		let resolved = try MLS.Slim.ResolvedProposal(
			resolving: proposal, from: try resolver(carrier: carrier, using: provider),
			using: provider, classifier: classifier, authentication: leafAuthentication)
		if case .customUpdate = resolved {
			throw MLS.GroupError.migratedUpdateHasNoPendingSecret
		}
		try Self.requireSlimMLS([resolved])
		return try sendProposal(
			provider, proposal, resolved: resolved, carrier: carrier, sign: sign,
			framing: framing, reuseGuard: reuseGuard, paddingLength: paddingLength,
			pendingUpdate: nil)
	}

	/// Proposes replacing this member's leaf with one under
	/// `encryptionKey`, optionally rotating to `newIdentity`. The secret key is
	/// kept in the group under either framing until a commit applies the update,
	/// so persist the group before transmitting. A throw leaves the group
	/// unchanged, and `sign` must not access it. Leaf policy is checked here
	/// only when rotating; receivers check it when a commit names the proposal.
	public mutating func proposeUpdate(
		_ provider: any MLS.CipherSuiteProvider,
		encryptionKey: (secretKey: MLS.HpkeSecretKey, publicKey: MLS.HpkePublicKey),
		sign: MLS.SigningClosure,
		framing: MLS.Slim.Envelope = .encrypted,
		reuseGuard: MLS.Framing.ReuseGuard? = nil,
		paddingLength: Int = 0,
		newIdentity: MLS.NewSigningIdentity? = nil
	) throws -> MLS.Slim.SentProposal {
		typealias Slim = MLS.Slim
		guard let current = core.memberViews[myLeafIndex] else {
			throw MLS.GroupError.ownLeafNotFound
		}
		let signatureKey = newIdentity?.signatureKey ?? current.signatureKey
		let credential = newIdentity?.credential ?? current.credential
		let tbs = try Slim.LeafNodeTBS(
			encryptionKeyRef: .compute(for: encryptionKey.publicKey, using: provider),
			signatureKeyRef: .compute(for: signatureKey, using: provider),
			credentialRef: .compute(for: credential, using: provider),
			capabilities: current.capabilities, source: .update,
			extensions: current.extensions,
			placement: .inGroup(groupID: context.groupID, leafIndex: myLeafIndex))
		if let newIdentity {
			try checkRotation(
				newIdentity, tbs: tbs, proposals: [],
				extensions: context.extensions,
				in: .updateProposal(replacedKey: current.encryptionKey))
		}
		let (resolved, objects) = try signedLeaf(
			tbs, encryptionKey: encryptionKey.publicKey, signatureKey: signatureKey,
			credential: credential, sign: sign, provider)
		try leafAuthentication.verify(
			resolved, .inGroup(groupID: context.groupID, leafIndex: myLeafIndex),
			provider)
		return try sendProposal(
			provider, .update(resolved.leafNode), resolved: .update(resolved),
			carrier: objects,
			sign: sign, framing: framing, reuseGuard: reuseGuard,
			paddingLength: paddingLength, pendingUpdate: encryptionKey)
	}

	/// Sends `applicationData` in the current epoch, signed inline and
	/// encrypted. Mutating: the own application ratchet advances.
	public mutating func protect(
		_ provider: any MLS.CipherSuiteProvider,
		applicationData: Data,
		authenticatedData: Data = Data(),
		sign: MLS.SigningClosure,
		reuseGuard: MLS.Framing.ReuseGuard? = nil,
		paddingLength: Int = 0
	) throws -> MLS.PrivateMessage {
		guard let current = core.memberViews[myLeafIndex] else {
			throw MLS.GroupError.ownLeafNotFound
		}
		let content = MLS.Slim.Content.application(applicationData)
		let (_, signature) = try signedFraming(
			MLS.Slim.FramedContent(
				groupID: context.groupID, epoch: context.epoch,
				sender: .member(myLeafIndex), authenticatedData: authenticatedData,
				content: content),
			wireFormat: MLS.Slim.Envelope.encrypted.wireFormat,
			key: current.signatureKey,
			sign: sign, provider)
		return try core.seal(
			try MLS.Slim.PrivateMessageContent(
				content: content,
				auth: MLS.Slim.FramedContentAuthData(
					signature: .signature(signature), confirmationTag: nil)
			).encode(paddingLength: 0),
			as: &membership, epoch: context.epoch, contentType: .application,
			authenticatedData: authenticatedData,
			reuseGuard: reuseGuard ?? MLS.Framing.ReuseGuard(provider.randomBytes(4)),
			paddingLength: paddingLength, provider)
	}
}

extension MLS.Slim.Group {
	/// The wire path for `nodes`, adding their keys and ciphertexts to
	/// `carrier` and their keys to `keys`.
	static func updatePath(
		leaf: MLS.Slim.LeafNode, nodes: [MLS.TreeKEM.PathNode<MLS.HpkePublicKey>],
		_ provider: any MLS.CipherSuiteProvider,
		carrier: inout MLS.Slim.LargeObjectCarrier,
		keys: inout [MLS.Slim.HPKEPublicKeyRef: MLS.HpkePublicKey]
	) throws -> MLS.Slim.UpdatePath {
		var wireNodes: [MLS.Slim.UpdatePathNode] = []
		for node in nodes {
			let ciphertexts = node.encryptedPathSecrets.compactMap { $0 }
			let keyRef = try MLS.Slim.HPKEPublicKeyRef.compute(
				for: node.encryptionKey, using: provider)
			keys[keyRef] = node.encryptionKey
			carrier.merge(
				MLS.Slim.LargeObjectCarrier(
					hpkePublicKeys: [node.encryptionKey],
					hpkeCiphertexts: ciphertexts))
			wireNodes.append(
				MLS.Slim.UpdatePathNode(
					encryptionKeyRef: keyRef,
					encryptedPathSecretRefs: try ciphertexts.map {
						try .compute(for: $0, using: provider)
					}))
		}
		return MLS.Slim.UpdatePath(leafNode: leaf, nodes: wireNodes)
	}

	/// A proposal framed and signed by this member. A private proposal spends
	/// a handshake generation; `pendingUpdate` keeps an Update's secret key
	/// until a commit applies it.
	mutating func sendProposal(
		_ provider: any MLS.CipherSuiteProvider, _ proposal: MLS.Slim.Proposal,
		resolved: MLS.Slim.ResolvedProposal, carrier: MLS.Slim.LargeObjectCarrier,
		sign: MLS.SigningClosure, framing: MLS.Slim.Envelope,
		reuseGuard: MLS.Framing.ReuseGuard?, paddingLength: Int,
		pendingUpdate: (secretKey: MLS.HpkeSecretKey, publicKey: MLS.HpkePublicKey)?
	) throws -> MLS.Slim.SentProposal {
		guard let current = core.memberViews[myLeafIndex] else {
			throw MLS.GroupError.ownLeafNotFound
		}
		let framed = MLS.Slim.FramedContent(
			groupID: context.groupID, epoch: context.epoch,
			sender: .member(myLeafIndex),
			authenticatedData: Data(), content: .proposal(proposal))
		let (signedContent, signature) = try signedFraming(
			framed, wireFormat: framing.wireFormat, key: current.signatureKey,
			sign: sign,
			provider)
		var outgoing = carrier
		var (message, auth, sealed) = try framedMessage(
			framed, signedContent: signedContent, signature: signature,
			confirmationTag: nil, framing: framing, reuseGuard: reuseGuard,
			paddingLength: paddingLength, carrier: &outgoing, provider)
		if let pendingUpdate {
			var pending = sealed.membership.pendingUpdate
			if pending?.epoch == context.epoch {
				pending?.updates.append(
					(pendingUpdate.publicKey, pendingUpdate.secretKey))
			} else {
				pending = (
					context.epoch, 2 * myLeafIndex.value,
					[(pendingUpdate.publicKey, pendingUpdate.secretKey)]
				)
			}
			sealed.membership.pendingUpdate = pending
		}
		let ref = try MLS.Slim.AuthenticatedContent(
			wireFormat: framing.wireFormat, content: framed, auth: auth
		).proposalRef(provider)
		self = sealed
		return MLS.Slim.SentProposal(
			message: message, carrier: outgoing,
			verified: MLS.Slim.VerifiedProposal(
				sender: myLeafIndex, epoch: context.epoch,
				groupID: context.groupID,
				proposal: proposal, ref: ref, resolved: resolved,
				content: MLS.Slim.AuthenticatedContent(
					wireFormat: framing.wireFormat, content: framed,
					auth: auth)))
	}

	/// `framed` as a public message, with its signature_ref's bytes added to
	/// `carrier`, or sealed as a private message with the signature inline.
	/// Returns the group with any spent generation.
	func framedMessage(
		_ framed: MLS.Slim.FramedContent, signedContent: MLS.Framing.SignedContent,
		signature: MLS.Slim.Signature, confirmationTag: MLS.ConfirmationTag?,
		framing: MLS.Slim.Envelope, reuseGuard: MLS.Framing.ReuseGuard?, paddingLength: Int,
		carrier: inout MLS.Slim.LargeObjectCarrier, _ provider: any MLS.CipherSuiteProvider
	) throws -> (message: MLS.Slim.Message, auth: MLS.Slim.FramedContentAuthData, group: Self) {
		var sealed = self
		switch framing {
		case .clear:
			carrier.signatures.append(signature)
			let auth = MLS.Slim.FramedContentAuthData(
				signature: .signatureRef(
					try .compute(for: signature, using: provider)),
				confirmationTag: confirmationTag)
			var authWriter = MLS.Writer()
			try auth.encode(
				contentType: framed.content.contentType, in: .clear, to: &authWriter
			)
			return (
				.publicMessage(
					MLS.Slim.PublicMessage(
						content: framed, auth: auth,
						membershipTag: try MLS.Framing.membershipTag(
							provider,
							membershipKey: core.epoch.membershipKey,
							signedContent: signedContent,
							encodedAuthData: Data(authWriter.bytes)))),
				auth, sealed
			)
		case .encrypted:
			let auth = MLS.Slim.FramedContentAuthData(
				signature: .signature(signature), confirmationTag: confirmationTag)
			let message = try sealed.core.seal(
				try MLS.Slim.PrivateMessageContent(
					content: framed.content, auth: auth
				)
				.encode(paddingLength: 0),
				as: &sealed.membership, epoch: context.epoch,
				contentType: framed.content.contentType, authenticatedData: Data(),
				reuseGuard: reuseGuard
					?? MLS.Framing.ReuseGuard(provider.randomBytes(4)),
				paddingLength: paddingLength, provider)
			return (.privateMessage(message), auth, sealed)
		}
	}

	/// `framed` signed in this epoch by `sign`, checked against `key` so a
	/// wrong signer fails before anything is spent.
	func signedFraming(
		_ framed: MLS.Slim.FramedContent, wireFormat: MLS.WireFormat,
		key: MLS.SignaturePublicKey, sign: MLS.SigningClosure,
		_ provider: any MLS.CipherSuiteProvider
	) throws -> (MLS.Framing.SignedContent, MLS.Slim.Signature) {
		let signedContent = try framed.signedContent(
			wireFormat: wireFormat, groupContext: context)
		let signature = MLS.Slim.Signature(
			try MLS.sign(
				sign, role: .framedContent, label: "FramedContentTBS",
				content: try signedContent.toBeSigned()))
		guard
			try MLS.verifyWithLabel(
				provider, publicKey: key, label: "FramedContentTBS",
				content: try signedContent.toBeSigned(), signature: signature.data)
		else { throw MLS.CryptoError.signatureVerificationFailed }
		return (signedContent, signature)
	}

	/// The objects any message can be resolved against: the call's `carrier`,
	/// then what this member already holds (-01 §6 local cache).
	func resolver(
		carrier: MLS.Slim.LargeObjectCarrier, using provider: any MLS.CipherSuiteProvider
	) throws -> MLS.Slim.LargeObjectResolver {
		var resolver = MLS.Slim.LargeObjectResolver()
		try resolver.add(carrier, using: provider)
		for key in keys.values { try resolver.add(key, using: provider) }
		for view in core.memberViews.values {
			try resolver.add(view.credential, using: provider)
			try resolver.add(view.signatureKey, using: provider)
		}
		return resolver
	}

	/// `list` resolved in order, each as framed by `sender` unless it is a
	/// reference to a verified proposal. Every missing object of every
	/// by-value proposal is reported at once.
	func resolvedProposals(
		_ list: [MLS.Slim.ProposalOrRef], sender: MLS.LeafIndex,
		verifiedProposals: [MLS.Slim.VerifiedProposal],
		from resolver: MLS.Slim.LargeObjectResolver,
		using provider: any MLS.CipherSuiteProvider,
		collectingUnknownProposals: Bool = false
	) throws -> [(proposal: MLS.Slim.ResolvedProposal, sender: MLS.Sender)] {
		var result: [(proposal: MLS.Slim.ResolvedProposal, sender: MLS.Sender)] = []
		var missing: Set<MLS.Slim.ReferenceID> = []
		var unknown: Set<MLS.HashReference> = []
		for entry in list {
			switch entry {
			case .proposal(let proposal):
				do {
					result.append(
						(
							try MLS.Slim.ResolvedProposal(
								resolving: proposal, from: resolver,
								using: provider,
								classifier: classifier,
								authentication: leafAuthentication),
							.member(sender)
						))
				} catch let error as MLS.Slim.UnresolvedReferences {
					missing.formUnion(error.missing)
				}
			case .reference(let ref):
				guard
					let verified = verifiedProposals.first(where: {
						$0.ref == ref
					})
				else {
					guard collectingUnknownProposals else {
						throw MLS.GroupError.unknownProposalReference
					}
					unknown.insert(ref)
					continue
				}
				guard verified.groupID == context.groupID else {
					throw MLS.GroupError.wrongGroup
				}
				guard verified.epoch == context.epoch else {
					throw MLS.GroupError.referencedProposalWrongEpoch(
						expected: context.epoch, actual: verified.epoch)
				}
				result.append((verified.resolved, .member(verified.sender)))
			}
		}
		if !unknown.isEmpty {
			throw MLS.Slim.UnresolvedProposalList(objects: missing, proposals: unknown)
		}
		if !missing.isEmpty { throw MLS.Slim.UnresolvedReferences(missing: missing) }
		return result
	}

	/// Rejects a proposal that places a leaf not listing `slim_mls` (Add or
	/// Update), a commit's path leaf that does not list it, and a
	/// GroupContextExtensions proposal that drops it. This package's reading
	/// of -01 §12, not the draft's.
	static func requireSlimMLS(
		_ proposals: [MLS.Slim.ResolvedProposal],
		pathLeaf: MLS.Slim.ResolvedLeafNode? = nil
	) throws {
		let slim = MLS.Slim.Draft01.ExtensionType.slimMLS
		let leaves = proposals.compactMap(\.leaf) + [pathLeaf].compactMap { $0 }
		for leaf in leaves where !leaf.leafNode.capabilities.extensions.contains(slim) {
			throw MLS.Slim.WireRuleError.slimMLSExtensionRequired
		}
		for case .groupContextExtensions(let extensions) in proposals
		where !extensions.contains(where: { $0.type == slim }) {
			throw MLS.Slim.WireRuleError.slimMLSExtensionRequired
		}
	}

	/// Signs `tbs` with `sign` as this member's leaf and resolves it against
	/// the objects it names, returned as the carrier a receiver needs.
	func signedLeaf(
		_ tbs: MLS.Slim.LeafNodeTBS, encryptionKey: MLS.HpkePublicKey,
		signatureKey: MLS.SignaturePublicKey, credential: MLS.Credential,
		sign: MLS.SigningClosure, _ provider: any MLS.CipherSuiteProvider
	) throws -> (resolved: MLS.Slim.ResolvedLeafNode, objects: MLS.Slim.LargeObjectCarrier) {
		typealias Slim = MLS.Slim
		let signature = Slim.Signature(
			try MLS.sign(
				sign, role: .leafNode, label: "LeafNodeTBS",
				content: try tbs.mlsEncoded()))
		let leaf = try Slim.LeafNode(
			tbs: tbs, signatureRef: try .compute(for: signature, using: provider),
			proof: nil)
		let objects = Slim.LargeObjectCarrier(
			hpkePublicKeys: [encryptionKey], signaturePublicKeys: [signatureKey],
			credentials: [credential], signatures: [signature])
		var resolver = Slim.LargeObjectResolver()
		try resolver.add(objects, using: provider)
		return (
			try Slim.ResolvedLeafNode(
				resolving: leaf, from: resolver, using: provider,
				authentication: leafAuthentication), objects
		)
	}

	/// What a rotating commit's path leaf must satisfy against the members
	/// that remain once `proposals` apply, so a rotation peers would reject
	/// is refused before anything is signed for it.
	func checkRotation(
		_ identity: MLS.NewSigningIdentity, tbs: MLS.Slim.LeafNodeTBS,
		proposals: [(proposal: MLS.Slim.ResolvedProposal, sender: MLS.Sender)],
		extensions: [MLS.Extension],
		in policy: MLS.GroupEngine.LeafPolicyContext<MLS.Slim.HPKEPublicKeyRef> =
			.commitUpdatePath
	) throws {
		let others = try MLS.Slim.EngineProjection.applyProposals(
			proposals, committer: myLeafIndex, to: core.tree,
			memberViews: core.memberViews
		).memberViews.filter { $0.key != myLeafIndex }
		let members = MLS.Slim.EngineProjection.memberRoster(of: others)
		let view = MLS.GroupEngine.LeafView(
			encryptionKey: tbs.encryptionKeyRef, signatureKey: identity.signatureKey,
			credential: identity.credential, capabilities: tbs.capabilities,
			source: tbs.source, extensions: tbs.extensions)
		try MLS.GroupEngine.validateLeafPolicy(
			view, in: policy,
			roster: MLS.GroupEngine.LeafPolicyRoster(
				groupRequirements: try MLS.GroupEngine.requiredCapabilities(
					in: extensions),
				memberCredentialTypes: members.credentialTypes,
				memberCapabilities: Array(members.byLeaf.values)),
			currentTime: nil, maxTotalLifetime: nil)
		if let clash = others.first(where: {
			$0.value.signatureKey == identity.signatureKey
		}) {
			throw MLS.GroupError.duplicateSignatureKey(leaf: clash.key)
		}
	}

	/// The PSK secret a commit over `proposals` derives, all-zero without PSK
	/// proposals.
	func pskSecret(
		of proposals: [MLS.Slim.ResolvedProposal],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes?,
		_ provider: any MLS.CipherSuiteProvider
	) throws -> SecretBytes {
		var resolved: [(encodedID: Data, psk: SecretBytes)] = []
		for case .preSharedKey(let id) in proposals {
			guard let secret = try core.resolvedPsk(for: id, external: psk) else {
				throw MLS.GroupError.unresolvedPreSharedKey
			}
			resolved.append((try id.mlsEncoded(), secret))
		}
		return try MLS.KeySchedule.pskSecret(provider, psks: resolved)
	}

	/// The key slot of the tree's node at `index`, if it is not blank.
	func slot(atNode index: UInt32) -> MLS.Slim.HPKEPublicKeyRef? {
		if MLS.TreeMath.isLeaf(index) {
			return core.tree.leaf(at: MLS.LeafIndex(value: index / 2))?.encryptionKey
		}
		return core.tree.parent(at: index)?.encryptionKey
	}

	/// The key slots of the tree's non-blank nodes.
	var treeSlots: Set<MLS.Slim.HPKEPublicKeyRef> {
		Set((0..<core.tree.nodeCount).compactMap { slot(atNode: $0) })
	}

	/// Drops keys and signatures the current tree no longer references.
	mutating func pruneStores() throws {
		let tree = core.tree
		let slots = treeSlots
		let signatureRefs = Set(
			try tree.nonBlankLeaves().map {
				try MLS.Slim.LeafNode(mlsEncoded: $0.record.encoded).signatureRef
			})
		keys = keys.filter { slots.contains($0.key) }
		signatures = signatures.filter { signatureRefs.contains($0.key) }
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

extension MLS.Slim.LargeObjectCarrier {
	mutating func merge(_ other: Self) {
		hpkePublicKeys += other.hpkePublicKeys
		signaturePublicKeys += other.signaturePublicKeys
		credentials += other.credentials
		hpkeCiphertexts += other.hpkeCiphertexts
		signatures += other.signatures
	}
}
