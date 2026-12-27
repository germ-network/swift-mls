import Foundation
import MLSCodec
import MLSFraming
import MLSVocabulary

extension MLS.RFC9420: MLS.Framing.Profile {}

extension MLS.RFC9420 {
	/// The content type and body of a ``FramedContent``.
	public typealias Content = MLS.Framing.Content<MLS.RFC9420>

	/// RFC 9420 §6's `FramedContent`.
	public typealias FramedContent = MLS.Framing.FramedContent<MLS.RFC9420>

	/// `struct { WireFormat wire_format; FramedContent content;
	/// FramedContentAuthData auth; } AuthenticatedContent;`
	public struct AuthenticatedContent: Sendable, Equatable {
		public var wireFormat: MLS.WireFormat
		public var content: FramedContent
		public var auth: MLS.FramedContentAuthData

		// `AuthenticatedContent` is plain wire data (it is `MLSDecodable`), so its
		// memberwise `init` is `public` like every other framing type's. It does
		// NOT prove the signature was checked — a caller can decode one from
		// arbitrary bytes — so the commit-processing core is not gated on this
		// type; it is gated on `VerifiedCommit`, whose `init` is module-internal
		// and minted only after verification (D17 §2.1, M-1). See `VerifiedCommit`.
		public init(
			wireFormat: MLS.WireFormat, content: FramedContent,
			auth: MLS.FramedContentAuthData
		) {
			self.wireFormat = wireFormat
			self.content = content
			self.auth = auth
		}
	}
}

extension MLS.RFC9420.AuthenticatedContent: MLSEncodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encode(wireFormat)
		try writer.encode(content)
		try auth.encodeRequiringSignature(
			contentType: content.content.contentType, to: &writer)
	}
}

extension MLS.RFC9420.AuthenticatedContent: MLSDecodable {
	public init(from reader: inout MLS.Reader) throws {
		wireFormat = try MLS.WireFormat(from: &reader)
		content = try MLS.RFC9420.FramedContent(from: &reader)
		auth = try MLS.FramedContentAuthData.decodeRequiringSignature(
			contentType: content.content.contentType, from: &reader)
	}
}
