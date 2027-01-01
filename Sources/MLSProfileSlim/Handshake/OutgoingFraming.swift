import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSVocabulary

extension MLS.Slim.Group {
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
				as: &sealed.localClient, epoch: context.epoch,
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
}
