import Foundation
import MLSCodec
import MLSVocabulary
import SecretBytes

extension MLS.GroupEngine {
	/// A saved commit or proposal:
	/// * `content`: the encoded `AuthenticatedContent`. It holds no keys, but
	///   may be decrypted from a private message, so it is kept confidential.
	/// * `validationTime`: the time a commit's KeyPackage lifetimes were
	///   checked against, reused on load. Nil if they weren't checked.
	///
	/// Each profile supplies its own format number.
	package struct HandshakeArchive: Codable, Sendable {
		package var format: UInt64
		@SecretField package var content: SecretBytes
		package var validationTime: UInt64?

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case format = 0
			case content = 1
			case validationTime = 2
		}

		package init(
			format: UInt64, content: Data, lifetimeCheck: MLS.LifetimeCheck?
		) throws {
			self.format = format
			self.content = try SecretBytes(bytes: content)
			validationTime = lifetimeCheck?.unixSeconds
		}

		package init(
			_ archive: SecretArchive, format expected: UInt64
		) throws {
			let probe = try archive.decode(FormatProbe.self)
			guard probe.format == expected else {
				throw MLS.SnapshotError.unsupportedFormat(probe.format)
			}
			self = try archive.decode(HandshakeArchive.self)
		}

		package var encodedContent: Data { content.withUnsafeBytes { Data($0) } }

		package var lifetimeCheck: MLS.LifetimeCheck {
			validationTime.map { .at(unixSeconds: $0) } ?? .unchecked
		}
	}
}
