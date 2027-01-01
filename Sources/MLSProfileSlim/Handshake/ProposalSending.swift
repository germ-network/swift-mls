import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSVocabulary

extension MLS.Slim.Group {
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
}

extension MLS.Slim.Group {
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
			var pending = sealed.localClient.pendingUpdate
			if pending?.epoch == context.epoch {
				pending?.updates.append(
					(pendingUpdate.publicKey, pendingUpdate.secretKey))
			} else {
				pending = (
					context.epoch, 2 * myLeafIndex.value,
					[(pendingUpdate.publicKey, pendingUpdate.secretKey)]
				)
			}
			sealed.localClient.pendingUpdate = pending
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
}
