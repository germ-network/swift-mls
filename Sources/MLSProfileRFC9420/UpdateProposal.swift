import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming

extension MLS.RFC9420.Group {
	/// Propose an Update per RFC 9420 §12.1.2
	///
	/// The corresponding secret to the Update is stored in the group and should
	/// be saved before the update is transmitted
	public mutating func proposeUpdate(
		_ provider: any MLS.CipherSuiteProvider,
		sign: MLS.RFC9420.SigningClosure,
		framing: HandshakeFraming = .privateMessage,
		newIdentity: MLS.RFC9420.NewSigningIdentity? = nil,
		authenticatedData: Data = Data()
	) throws -> MLS.RFC9420.SentProposal {
		// Proposes for the sole local membership; `ambiguousMembership` at N ≠ 1,
		// where `proposingUpdate(as:)` names it (slice 3b: the pending self-Update
		// and the seal are both per-membership now, so this is N > 1-correct).
		try proposeUpdate(
			membershipIndex: try soleMembershipIndex(), provider,
			sign: sign, framing: framing, newIdentity: newIdentity,
			authenticatedData: authenticatedData)
	}

	/// `signingKey:` sugar over the closure form above (ADR 0002), `authenticatedData`
	/// included. `newIdentity:` is legitimate here too for a credential-only
	/// rotation (M1) — see `committing`'s matching overload.
	public mutating func proposeUpdate(
		_ provider: any MLS.CipherSuiteProvider,
		signingKey: MLS.SignatureSecretKey,
		framing: HandshakeFraming = .privateMessage,
		newIdentity: MLS.RFC9420.NewSigningIdentity? = nil,
		authenticatedData: Data = Data()
	) throws -> MLS.RFC9420.SentProposal {
		try proposeUpdate(
			provider, sign: MLS.RFC9420.signingClosure(provider, signingKey),
			framing: framing, newIdentity: newIdentity,
			authenticatedData: authenticatedData)
	}

	mutating func proposeUpdate(
		membershipIndex: Int,
		_ provider: any MLS.CipherSuiteProvider,
		sign: MLS.RFC9420.SigningClosure,
		framing: HandshakeFraming = .privateMessage,
		newIdentity: MLS.RFC9420.NewSigningIdentity? = nil,
		authenticatedData: Data = Data()
	) throws -> MLS.RFC9420.SentProposal {
		let leaf = memberships[membershipIndex].leafIndex
		guard let currentRecord = tree.leaf(at: leaf) else {
			throw MLS.RFC9420.GroupError.ownLeafNotFound
		}
		let currentLeaf = try MLS.RFC9420.LeafNode(mlsEncoded: currentRecord.encoded)
		let (newSecretKey, newPublicKey) = try provider.hpkeGenerateKeyPair()

		var updateLeaf = currentLeaf
		updateLeaf.encryptionKey = newPublicKey
		if let newIdentity {
			updateLeaf.credential = newIdentity.credential
			updateLeaf.signatureKey = newIdentity.signatureKey
		}
		updateLeaf.source = .update
		updateLeaf.signature = Data()
		if newIdentity != nil {
			// SC-2: policy validated BEFORE signing, mirroring `committing`'s S1
			// reorder -- a policy-invalid rotation must never burn a `.leafNode`
			// signature (a ticket a stateful signer, ADR 0002, may not be able to
			// un-consume). `updateLeaf.capabilities` is untouched by `newIdentity`
			// (it carries only a credential/signature key), so this checks the NEW
			// credential against the group's OTHER members -- the same predicate
			// the receive side runs in `validateProposalList`
			// (`.updateProposal(replacing:)`), against the CURRENT tree/context
			// here since no commit exists yet to provision a new one.
			var memberCapabilities: [MLS.RFC9420.Capabilities] = []
			var memberCredentialTypes: Set<MLS.RFC9420.CredentialType> = []
			for (index, record) in tree.nonBlankLeaves() where index != leaf {
				let member = try MLS.RFC9420.LeafNode(mlsEncoded: record.encoded)
				memberCapabilities.append(member.capabilities)
				memberCredentialTypes.insert(member.credential.credentialType)
			}
			try updateLeaf.validatePolicy(
				.updateProposal(replacing: currentLeaf),
				groupRequirements: try context.extensions.requiredCapabilities(),
				memberCredentialTypes: memberCredentialTypes,
				memberCapabilities: memberCapabilities)
		}
		// A rotation self-signs the new leaf with the NEW key — receivers verify
		// it against the leaf's own embedded `signatureKey` (§7.3) — while the
		// enclosing proposal stays framed under the CALLER's CURRENT key below,
		// which is what a receiver checks against the pre-commit
		// sender leaf.
		updateLeaf.signature = try MLS.sign(
			sign, role: .leafNode, label: "LeafNodeTBS",
			content: try updateLeaf.toBeSigned(
				placement: .inGroup(
					groupID: context.groupID, leafIndex: leaf)))
		// S2: self-verify, the same guard `committing`'s path leaf gets --
		// without it, a closure that mis-routes `.leafNode` to the wrong key
		// passes a receiver's proposal verification (which checks the ENCLOSING proposal
		// against the pre-commit sender leaf, a different key when rotating)
		// and only detonates in every peer's `applyProposals` at commit time.
		try updateLeaf.verifySignature(
			provider,
			placement: .inGroup(groupID: context.groupID, leafIndex: leaf))

		let framed = MLS.RFC9420.FramedContent(
			groupID: context.groupID, epoch: context.epoch,
			sender: .member(leaf), authenticatedData: authenticatedData,
			content: .proposal(.update(updateLeaf)))

		var updated = self
		let message: MLS.RFC9420.Message
		let authenticated: MLS.RFC9420.AuthenticatedContent
		switch framing {
		case .publicMessage:
			let (signedContent, signature) = try MLS.RFC9420.signPublic(
				provider, content: framed, groupContext: context, sign: sign)
			let sealed = try MLS.RFC9420.sealPublic(
				provider, content: framed, signedContent: signedContent,
				signature: signature, confirmationTag: nil,
				membershipKey: epoch.membershipKey)
			message = .publicMessage(sealed)
			authenticated = .init(
				wireFormat: .publicMessage, content: framed, auth: sealed.auth)
		case .privateMessage:
			// `ref` must cover the signature that was sent, so reuse it.
			let (sealed, signature) = try updated.protectContent(
				membershipIndex: membershipIndex, provider,
				content: .proposal(.update(updateLeaf)),
				authenticatedData: authenticatedData, sign: sign,
				reuseGuard: MLS.Framing.ReuseGuard(provider.randomBytes(4)),
				paddingLength: 0)
			message = .privateMessage(sealed)
			authenticated = .init(
				wireFormat: .privateMessage, content: framed,
				auth: .init(signature: signature, confirmationTag: nil))
		}

		// SC-1: self-verify the enclosing proposal's envelope signature against
		// the PROPOSER'S CURRENT leaf key -- the key a
		// receiver checks it against (never the `newIdentity` leaf a
		// rotation embeds: that key is what the leaf's OWN `.leafNode` signature
		// routes to, not the enclosing `.framedContent`). Catches a closure that
		// mis-routes `.framedContent` before ever sending a proposal every peer
		// would reject.
		let envelopeSignedContent = MLS.Framing.SignedContent(
			protocolVersion: .mls10,
			wireFormat: authenticated.wireFormat,
			encodedContent: try authenticated.content.mlsEncoded(),
			encodedGroupContext: authenticated.content.sender.bindsGroupContext
				? try context.mlsEncoded() : nil)
		guard let signature = authenticated.auth.signature,
			try MLS.verifyWithLabel(
				provider, publicKey: currentLeaf.signatureKey,
				label: "FramedContentTBS",
				content: envelopeSignedContent.toBeSigned(),
				signature: signature.data)
		else { throw MLS.CryptoError.signatureVerificationFailed }

		let ref = try MLS.RFC9420.proposalRef(provider, authenticated)
		if updated.memberships[membershipIndex].pendingUpdate?.epoch == context.epoch {
			updated.memberships[membershipIndex].pendingUpdate?.updates.append(
				(publicKey: newPublicKey, secret: newSecretKey))
		} else {
			updated.memberships[membershipIndex].pendingUpdate = (
				epoch: context.epoch, node: 2 * leaf.value,
				updates: [(publicKey: newPublicKey, secret: newSecretKey)]
			)
		}
		self = updated
		return MLS.RFC9420.SentProposal(
			message: message, ref: ref,
			verified: MLS.RFC9420.VerifiedProposal(verified: authenticated))
	}
}
