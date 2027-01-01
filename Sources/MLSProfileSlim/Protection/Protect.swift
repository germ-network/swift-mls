import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSVocabulary

extension MLS.Slim.Group {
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
			as: &localClient, epoch: context.epoch, contentType: .application,
			authenticatedData: authenticatedData,
			reuseGuard: reuseGuard ?? MLS.Framing.ReuseGuard(provider.randomBytes(4)),
			paddingLength: paddingLength, provider)
	}
}
