import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSVocabulary

@testable import MLSProfileSlim

/// Rewrites a commit a member sent, to put one defect in an otherwise
/// authentic message: edits are re-signed and re-tagged unless a field is
/// overridden.
extension Fixture {
	struct Draft {
		var framed: MLS.Slim.FramedContent
		var confirmationTag: MLS.ConfirmationTag
		var signatureBytes: Data?
		var membershipTag: MLS.MembershipTag?
		var carrier: MLS.Slim.LargeObjectCarrier
		/// Whether a single-signature commit's path leaf is re-signed after
		/// the edit with an OuterUpdateHash that covers the edited commit.
		var resealsLeaf = true
		/// Signs the resealed leaf in place of the sender, for a leaf whose
		/// signature does not verify under the sender's key.
		var leafSigner: Signer?
		/// Applied after the leaf is re-sealed, so an edit made here is not
		/// covered by the leaf's OuterUpdateHash.
		var afterReseal: ((inout Draft) -> Void)?

		var commit: MLS.Slim.Commit {
			get {
				guard case .commit(let commit) = framed.content else {
					preconditionFailure("not a commit")
				}
				return commit
			}
			set { framed.content = .commit(newValue) }
		}
	}

	/// `sent`'s public commit as an editable draft.
	static func draft(of sent: Sent) throws -> Draft {
		guard case .publicMessage(let message) = sent.message,
			let tag = message.auth.confirmationTag
		else { throw Failure("not a public commit") }
		return Draft(
			framed: message.content, confirmationTag: tag, signatureBytes: nil,
			membershipTag: nil, carrier: sent.carrier)
	}

	/// Whether -01 §9.4 applies to `draft` sent by `member`: a path whose leaf
	/// keeps the sender's signature key.
	static func appliesSingleSignature(_ draft: Draft, _ member: Member) throws -> Bool {
		guard case .commit(let commit) = draft.framed.content, let path = commit.path
		else { return false }
		return path.leafNode.signatureKeyRef == (try member.signer.signatureKeyRef)
	}

	/// `draft`'s path leaf re-signed with the OuterUpdateHash of its edited
	/// commit, so a forgery that edits a single-signature commit still passes
	/// the §9.4 check unless it sets `resealsLeaf` to false.
	static func resealLeaf(
		_ draft: inout Draft, _ member: Member, group: MLS.Slim.Group,
		wireFormat: MLS.WireFormat
	) throws {
		guard draft.resealsLeaf, try appliesSingleSignature(draft, member),
			case .member(let sender) = draft.framed.sender,
			let path = draft.commit.path
		else { return }
		let provider = member.provider
		let old = try path.leafNode.toBeSigned(
			placement: .inGroup(groupID: group.context.groupID, leafIndex: sender))
		let hash = try MLS.Slim.OuterUpdateHash.compute(
			for: draft.framed, wireFormat: wireFormat, groupContext: group.context,
			using: provider)
		let tbs = try MLS.Slim.LeafNodeTBS(
			encryptionKeyRef: old.encryptionKeyRef,
			signatureKeyRef: old.signatureKeyRef,
			credentialRef: old.credentialRef, capabilities: old.capabilities,
			source: old.source,
			extensions: old.extensions.settingComponent(
				MLS.Slim.Draft01.ComponentID.outerUpdateHash, to: hash.mlsEncoded()),
			placement: old.placement)
		let signature = MLS.Slim.Signature(
			try (draft.leafSigner ?? member.signer).sign(
				label: "LeafNodeTBS", content: tbs.mlsEncoded()))
		var commit = draft.commit
		commit.path?.leafNode = try MLS.Slim.LeafNode(
			tbs: tbs, signatureRef: .compute(for: signature, using: provider),
			proof: nil)
		draft.commit = commit
		draft.carrier.signatures.append(signature)
	}

	/// The public message and carrier for `draft`, framed by `sent.before`.
	/// The framing signature is omitted when `omitSignature` says so, and by
	/// default when -01 §9.4 applies and `draft` sets no signature bytes.
	static func publicForgery(
		_ sent: Sent, _ member: Member, omitSignature: Bool? = nil,
		_ edit: (inout Draft) throws -> Void = { _ in }
	) throws -> (message: MLS.Slim.Message, carrier: MLS.Slim.LargeObjectCarrier) {
		var draft = try draft(of: sent)
		try edit(&draft)
		try resealLeaf(
			&draft, member, group: sent.before,
			wireFormat: MLS.Slim.Envelope.clear.wireFormat)
		draft.afterReseal?(&draft)
		let omit =
			try omitSignature
			?? (draft.signatureBytes == nil && appliesSingleSignature(draft, member))
		return try publicMessage(
			from: sent.before, member, draft.framed, omitSignature: omit,
			confirmationTag: draft.confirmationTag,
			signatureBytes: draft.signatureBytes, membershipTag: draft.membershipTag,
			carrier: draft.carrier)
	}

	/// A public message framing `framed` as `group`'s member, signed and tagged
	/// unless a field is overridden.
	static func publicMessage(
		from group: MLS.Slim.Group, _ member: Member, _ framed: MLS.Slim.FramedContent,
		omitSignature: Bool = false, confirmationTag: MLS.ConfirmationTag? = nil,
		signatureBytes: Data? = nil,
		membershipTag: MLS.MembershipTag? = nil,
		carrier: MLS.Slim.LargeObjectCarrier = .init()
	) throws -> (message: MLS.Slim.Message, carrier: MLS.Slim.LargeObjectCarrier) {
		let provider = member.provider
		let signedContent = try framed.signedContent(
			wireFormat: MLS.Slim.Envelope.clear.wireFormat, groupContext: group.context)
		let signature = MLS.Slim.Signature(
			try signatureBytes
				?? MLS.sign(
					member.sign, role: .framedContent,
					label: "FramedContentTBS",
					content: try signedContent.toBeSigned()))
		let auth = MLS.Slim.FramedContentAuthData(
			signature: omitSignature
				? nil
				: .signatureRef(try .compute(for: signature, using: provider)),
			confirmationTag: confirmationTag)
		var authWriter = MLS.Writer()
		try auth.encode(
			contentType: framed.content.contentType, in: .clear, to: &authWriter)
		var outgoing = carrier
		if !omitSignature { outgoing.signatures.append(signature) }
		return (
			.publicMessage(
				MLS.Slim.PublicMessage(
					content: framed, auth: auth,
					membershipTag: try membershipTag
						?? MLS.Framing.membershipTag(
							provider,
							membershipKey: group.core.epoch
								.membershipKey,
							signedContent: signedContent,
							encodedAuthData: Data(authWriter.bytes)))),
			outgoing
		)
	}

	/// The same commit content as a private message sealed by `sent.before`'s
	/// member, which spends one of its handshake generations. The content
	/// keeps the public commit's confirmation tag, which is wrong for the
	/// private framing's transcript, unless `edit` replaces it.
	/// `omitSignature` is as for ``publicForgery(_:_:omitSignature:_:)``.
	static func privateForgery(
		_ sent: Sent, _ member: Member, omitSignature: Bool? = nil,
		_ edit: (inout Draft) throws -> Void = { _ in }
	) throws -> (message: MLS.Slim.Message, carrier: MLS.Slim.LargeObjectCarrier) {
		var draft = try draft(of: sent)
		try edit(&draft)
		var sender = sent.before
		try resealLeaf(
			&draft, member, group: sender,
			wireFormat: MLS.Slim.Envelope.encrypted.wireFormat)
		draft.afterReseal?(&draft)
		let omit =
			try omitSignature
			?? (draft.signatureBytes == nil && appliesSingleSignature(draft, member))
		let signedContent = try draft.framed.signedContent(
			wireFormat: MLS.Slim.Envelope.encrypted.wireFormat,
			groupContext: sender.context)
		let signature = MLS.Slim.Signature(
			try draft.signatureBytes
				?? MLS.sign(
					member.sign, role: .framedContent,
					label: "FramedContentTBS",
					content: try signedContent.toBeSigned()))
		let body = try MLS.Slim.PrivateMessageContent(
			content: draft.framed.content,
			auth: MLS.Slim.FramedContentAuthData(
				signature: omit ? nil : .signature(signature),
				confirmationTag: draft.confirmationTag)
		).encode(paddingLength: 0)
		return (
			.privateMessage(try seal(&sender, member, body, .commit)), draft.carrier
		)
	}

	/// `body` sealed as `contentType` by `group`'s member.
	static func seal(
		_ group: inout MLS.Slim.Group, _ member: Member, _ body: Data,
		_ contentType: MLS.ContentType
	) throws -> MLS.PrivateMessage {
		try group.core.seal(
			body, as: &group.membership, epoch: group.context.epoch,
			contentType: contentType, authenticatedData: Data(),
			reuseGuard: MLS.Framing.ReuseGuard(Data(repeating: 1, count: 4)),
			paddingLength: 0, member.provider)
	}
}

extension Fixture.Draft {
	mutating func add(_ other: MLS.Slim.LargeObjectCarrier) {
		carrier.merge(other)
	}
}

extension Fixture {
	/// `message` opened by `group`'s member, whose own copy of the group is
	/// left untouched.
	static func openedContent(
		_ group: MLS.Slim.Group, _ member: Member, _ message: MLS.PrivateMessage
	) throws -> MLS.Slim.PrivateMessageContent {
		var copy = group
		return try copy.core.openPrivate(
			message, localLeaves: [copy.myLeafIndex], member.provider
		) { reader in
			try MLS.Slim.PrivateMessageContent.decode(
				Data(try reader.readBytes(reader.bytesRemaining)),
				contentType: message.contentType)
		}.body
	}

	/// An application message from `group`'s member with `signature` as its
	/// framing signature.
	static func applicationMessage(
		_ group: MLS.Slim.Group, _ member: Member, _ data: Data, signature: Data
	) throws -> MLS.PrivateMessage {
		var sender = group
		return try seal(
			&sender, member,
			MLS.Slim.PrivateMessageContent(
				content: .application(data),
				auth: MLS.Slim.FramedContentAuthData(
					signature: .signature(MLS.Slim.Signature(signature)),
					confirmationTag: nil)
			).encode(paddingLength: 0), .application)
	}
}
