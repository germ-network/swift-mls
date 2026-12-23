import Foundation
import MLSCodec
import MLSVocabulary
import SecretBytes

extension MLS.GroupEngine {
	/// A saved handshake message: the encoded `AuthenticatedContent` of a
	/// commit or proposal, and the lifetime check a commit was first validated
	/// under. Each profile supplies its own format number.
	package struct HandshakeArchive: Codable, Sendable {
		package var format: UInt64
		@SecretField package var content: SecretBytes
		package var lifetime: UInt64?

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case format = 0
			case content = 1
			case lifetime = 2
		}

		package init(
			format: UInt64, content: Data, lifetimeCheck: MLS.LifetimeCheck?
		) throws {
			self.format = format
			self.content = try SecretBytes(bytes: content)
			lifetime = lifetimeCheck?.unixSeconds
		}

		package init(
			_ archive: SecretArchive, format expected: UInt64,
			unsupported: (UInt64) -> any Error
		) throws {
			let probe = try archive.decode(FormatProbe.self)
			guard probe.format == expected else { throw unsupported(probe.format) }
			self = try archive.decode(HandshakeArchive.self)
		}

		package var encodedContent: Data { content.withUnsafeBytes { Data($0) } }

		package var lifetimeCheck: MLS.LifetimeCheck {
			lifetime.map { .at(unixSeconds: $0) } ?? .unchecked
		}
	}
}
