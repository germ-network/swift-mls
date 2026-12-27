import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSTreeMath

extension MLS.RFC9420 {
	/// RFC 9420 §6: "Applications MUST use PrivateMessage to encrypt
	/// application messages." Checked here, in `protectPublic` alone — not
	/// in `PublicMessage`'s own decoder, which must still accept an
	/// `application_data`-carrying `PublicMessage` if handed one (e.g. by
	/// `messages.json`'s own `public_message_application` vectors, testing
	/// exactly this shape in isolation from the rule this function enforces).
	public static func protectPublic(
		_ provider: any MLS.CipherSuiteProvider, content: FramedContent,
		groupContext: GroupContext,
		confirmationTag: MLS.ConfirmationTag?, sign: SigningClosure,
		membershipKey: some ContiguousBytes
	) throws -> PublicMessage {
		let (signedContent, signature) = try signPublic(
			provider, content: content, groupContext: groupContext, sign: sign)
		return try sealPublic(
			provider, content: content, signedContent: signedContent,
			signature: signature, confirmationTag: confirmationTag,
			membershipKey: membershipKey)
	}

	/// `signingKey:` sugar over the closure form above (ADR 0002).
	public static func protectPublic(
		_ provider: any MLS.CipherSuiteProvider, content: FramedContent,
		groupContext: GroupContext,
		confirmationTag: MLS.ConfirmationTag?, signingKey: MLS.SignatureSecretKey,
		membershipKey: some ContiguousBytes
	) throws -> PublicMessage {
		try protectPublic(
			provider, content: content, groupContext: groupContext,
			confirmationTag: confirmationTag,
			sign: signingClosure(provider, signingKey), membershipKey: membershipKey)
	}

	/// The signing half of `protectPublic`, split out because commit
	/// construction cannot use the whole: RFC 9420 §12.4.1's confirmation
	/// tag is computed over a transcript hash that *includes this
	/// signature*, so the tag does not exist yet when the signature is
	/// made — and signing twice is not an option, since signatures are
	/// randomized under CryptoKit (ECDSA on every curve, and Ed25519 via
	/// CryptoKit's own hedged signing) even though swift-crypto's
	/// BoringSSL backend on Linux signs Ed25519 deterministically (RFC
	/// 8032). A committer signs here, chains the transcript, derives the
	/// new epoch and its tag, then seals with `sealPublic`.
	public static func signPublic(
		_ provider: any MLS.CipherSuiteProvider, content: FramedContent,
		groupContext: GroupContext, sign: SigningClosure
	) throws -> (signedContent: MLS.Framing.SignedContent, signature: MLS.Signature) {
		if case .application = content.content {
			throw MLS.FramingError.applicationContentMustNotBePublic
		}

		let signedContent = MLS.Framing.SignedContent(
			protocolVersion: .mls10, wireFormat: .publicMessage,
			encodedContent: try content.mlsEncoded(),
			encodedGroupContext: content.sender.bindsGroupContext
				? try groupContext.mlsEncoded() : nil)
		let signature = MLS.Signature(
			try MLS.sign(
				sign, role: .framedContent, label: "FramedContentTBS",
				content: try signedContent.toBeSigned()))
		return (signedContent, signature)
	}

	/// `signingKey:` sugar over the closure form above (ADR 0002).
	public static func signPublic(
		_ provider: any MLS.CipherSuiteProvider, content: FramedContent,
		groupContext: GroupContext, signingKey: MLS.SignatureSecretKey
	) throws -> (signedContent: MLS.Framing.SignedContent, signature: MLS.Signature) {
		try signPublic(
			provider, content: content, groupContext: groupContext,
			sign: signingClosure(provider, signingKey))
	}

	/// The tagging half — see `signPublic`.
	public static func sealPublic(
		_ provider: any MLS.CipherSuiteProvider, content: FramedContent,
		signedContent: MLS.Framing.SignedContent, signature: MLS.Signature,
		confirmationTag: MLS.ConfirmationTag?, membershipKey: some ContiguousBytes
	) throws -> PublicMessage {
		let auth = MLS.FramedContentAuthData(
			signature: signature, confirmationTag: confirmationTag)

		var membershipTag: MLS.MembershipTag?
		if content.sender.carriesMembershipTag {
			var authWriter = MLS.Writer()
			try auth.encodeRequiringSignature(
				contentType: content.content.contentType, to: &authWriter)
			membershipTag = try MLS.Framing.membershipTag(
				provider, membershipKey: membershipKey,
				signedContent: signedContent,
				encodedAuthData: Data(authWriter.bytes))
		}

		return PublicMessage(content: content, auth: auth, membershipTag: membershipTag)
	}

	public static func verifyPublic(
		_ provider: any MLS.CipherSuiteProvider, message: PublicMessage,
		groupContext: GroupContext,
		verificationKey: MLS.SignaturePublicKey, membershipKey: some ContiguousBytes
	) throws -> Bool {
		// §6's MUST-NOT is a receive-side rule as much as a send-side one:
		// `PublicMessage`'s own decoder must still accept an
		// application-content message handed to it (e.g. by
		// `messages.json`'s own `public_message_application` records,
		// testing that shape in isolation) — but verifying one as legitimate
		// would defeat the rule `protectPublic` enforces on the way out.
		if case .application = message.content.content {
			throw MLS.FramingError.applicationContentMustNotBePublic
		}

		let signedContent = MLS.Framing.SignedContent(
			protocolVersion: .mls10, wireFormat: .publicMessage,
			encodedContent: try message.content.mlsEncoded(),
			encodedGroupContext: message.content.sender.bindsGroupContext
				? try groupContext.mlsEncoded() : nil)

		guard let signature = message.auth.signature else {
			throw MLS.FramingError.signatureRequired
		}
		let signatureValid = try MLS.verifyWithLabel(
			provider, publicKey: verificationKey, label: "FramedContentTBS",
			content: try signedContent.toBeSigned(), signature: signature.data)
		guard signatureValid else { return false }

		guard message.content.sender.carriesMembershipTag else { return true }
		guard let membershipTag = message.membershipTag else {
			throw MLS.FramingError.membershipTagMissing
		}
		var authWriter = MLS.Writer()
		try message.auth.encodeRequiringSignature(
			contentType: message.content.content.contentType, to: &authWriter)
		let expected = try MLS.Framing.membershipTag(
			provider, membershipKey: membershipKey, signedContent: signedContent,
			encodedAuthData: Data(authWriter.bytes))
		return expected == membershipTag
	}

	/// The signing half for private framing — the counterpart to
	/// `signPublic`, split out so a commit can sign, chain its transcript,
	/// derive its confirmation tag, and only then seal. A private commit's
	/// transcript is computed over `wireFormat: .privateMessage`, so it must
	/// sign here, not via `signPublic`. Application content is allowed —
	/// unlike `signPublic`, private framing is where it belongs. The same
	/// split also lets `proposeUpdate` compute a `ProposalRef` over the
	/// exact signature that seals the proposal, not a second one.
	public static func signPrivate(
		_ provider: any MLS.CipherSuiteProvider, content: FramedContent,
		groupContext: GroupContext, sign: SigningClosure
	) throws -> (signedContent: MLS.Framing.SignedContent, signature: MLS.Signature) {
		let signedContent = MLS.Framing.SignedContent(
			protocolVersion: .mls10, wireFormat: .privateMessage,
			encodedContent: try content.mlsEncoded(),
			encodedGroupContext: content.sender.bindsGroupContext
				? try groupContext.mlsEncoded() : nil)
		let signature = MLS.Signature(
			try MLS.sign(
				sign, role: .framedContent, label: "FramedContentTBS",
				content: try signedContent.toBeSigned()))
		return (signedContent, signature)
	}

	/// `signingKey:` sugar over the closure form above (ADR 0002).
	public static func signPrivate(
		_ provider: any MLS.CipherSuiteProvider, content: FramedContent,
		groupContext: GroupContext, signingKey: MLS.SignatureSecretKey
	) throws -> (signedContent: MLS.Framing.SignedContent, signature: MLS.Signature) {
		try signPrivate(
			provider, content: content, groupContext: groupContext,
			sign: signingClosure(provider, signingKey))
	}

	/// Verifies the `FramedContentTBS` signature over a decrypted private
	/// message and assembles the authenticated frame.
	static func authenticate(
		_ provider: any MLS.CipherSuiteProvider,
		_ messageContent: PrivateMessageContent, of message: PrivateMessage,
		senderData: MLS.Framing.SenderData, groupContext: GroupContext,
		verificationKey: @autoclosure () throws -> MLS.SignaturePublicKey
	) throws -> AuthenticatedContent {
		let content = FramedContent(
			groupID: message.groupID, epoch: message.epoch,
			sender: .member(senderData.leafIndex),
			authenticatedData: message.authenticatedData,
			content: messageContent.content)

		let signedContent = MLS.Framing.SignedContent(
			protocolVersion: .mls10, wireFormat: .privateMessage,
			encodedContent: try content.mlsEncoded(),
			encodedGroupContext: content.sender.bindsGroupContext
				? try groupContext.mlsEncoded() : nil)
		guard let signature = messageContent.auth.signature else {
			throw MLS.FramingError.signatureRequired
		}
		let signatureValid = try MLS.verifyWithLabel(
			provider, publicKey: try verificationKey(),
			label: "FramedContentTBS",
			content: try signedContent.toBeSigned(), signature: signature.data)
		guard signatureValid else { throw MLS.CryptoError.signatureVerificationFailed }

		return AuthenticatedContent(
			wireFormat: .privateMessage, content: content, auth: messageContent.auth)
	}
}
