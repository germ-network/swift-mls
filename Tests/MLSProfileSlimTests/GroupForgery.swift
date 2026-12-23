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

	/// The public message and carrier for `draft`, framed by `sent.before`.
	static func publicForgery(
		_ sent: Sent, _ member: Member, _ edit: (inout Draft) throws -> Void
	) throws -> (message: MLS.Slim.Message, carrier: MLS.Slim.LargeObjectCarrier) {
		var draft = try draft(of: sent)
		try edit(&draft)
		return try publicMessage(
			from: sent.before, member, draft.framed,
			confirmationTag: draft.confirmationTag,
			signatureBytes: draft.signatureBytes, membershipTag: draft.membershipTag,
			carrier: draft.carrier)
	}

	/// A public message framing `framed` as `group`'s member, signed and tagged
	/// unless a field is overridden.
	static func publicMessage(
		from group: MLS.Slim.Group, _ member: Member, _ framed: MLS.Slim.FramedContent,
		confirmationTag: MLS.ConfirmationTag? = nil, signatureBytes: Data? = nil,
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
			signature: .signatureRef(try .compute(for: signature, using: provider)),
			confirmationTag: confirmationTag)
		var authWriter = MLS.Writer()
		try auth.encode(
			contentType: framed.content.contentType, in: .clear, to: &authWriter)
		var outgoing = carrier
		outgoing.signatures.append(signature)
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
	/// `omitSignature` writes the content without a framing signature.
	static func privateForgery(
		_ sent: Sent, _ member: Member, omitSignature: Bool = false,
		_ edit: (inout Draft) throws -> Void = { _ in }
	) throws -> (message: MLS.Slim.Message, carrier: MLS.Slim.LargeObjectCarrier) {
		var draft = try draft(of: sent)
		try edit(&draft)
		var sender = sent.before
		let signedContent = try draft.framed.signedContent(
			wireFormat: MLS.Slim.Envelope.encrypted.wireFormat,
			groupContext: sender.context)
		let signature = MLS.Slim.Signature(
			try draft.signatureBytes
				?? MLS.sign(
					member.sign, role: .framedContent,
					label: "FramedContentTBS",
					content: try signedContent.toBeSigned()))
		let body: Data
		if omitSignature {
			var writer = MLS.Writer()
			try writer.encode(draft.commit)
			try writer.encodeOptional(Optional<MLS.Slim.SignatureOrRef>.none)
			try writer.encode(draft.confirmationTag)
			body = Data(writer.bytes)
		} else {
			body = try MLS.Slim.PrivateMessageContent(
				content: draft.framed.content,
				auth: MLS.Slim.FramedContentAuthData(
					signature: .signature(signature),
					confirmationTag: draft.confirmationTag)
			).encode(paddingLength: 0)
		}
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
			message, localLeaves: [copy.myLeafIndex], member.provider,
			decode: { reader in
				try MLS.Slim.PrivateMessageContent.decode(
					Data(try reader.readBytes(reader.bytesRemaining)),
					contentType: message.contentType)
			},
			verify: { $0.body })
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
