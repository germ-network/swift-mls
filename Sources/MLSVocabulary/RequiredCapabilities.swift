import Foundation
import MLSCodec

extension MLS {
	/// `struct { ExtensionType extension_types<V>; ProposalType
	/// proposal_types<V>; CredentialType credential_types<V>; }
	/// RequiredCapabilities;` — RFC 9420 §11.1.
	public struct RequiredCapabilities: Sendable, Equatable, MLSCodable {
		public var extensionTypes: [ExtensionType]
		public var proposalTypes: [ProposalType]
		public var credentialTypes: [CredentialType]

		public init(
			extensionTypes: [ExtensionType] = [], proposalTypes: [ProposalType] = [],
			credentialTypes: [CredentialType] = []
		) {
			self.extensionTypes = extensionTypes
			self.proposalTypes = proposalTypes
			self.credentialTypes = credentialTypes
		}

		public func encode(to writer: inout MLS.Writer) throws {
			try writer.encodeVector(extensionTypes)
			try writer.encodeVector(proposalTypes)
			try writer.encodeVector(credentialTypes)
		}

		public init(from reader: inout MLS.Reader) throws {
			extensionTypes = try reader.decodeVector()
			proposalTypes = try reader.decodeVector()
			credentialTypes = try reader.decodeVector()
		}
	}

	/// The extension and proposal types RFC 9420 §7.2 calls "default":
	/// assumed implemented by every client, and therefore "MUST NOT be
	/// listed" in a leaf's `capabilities`. Load-bearing in two profile
	/// checks, because two other sections read as if they contradict §7.2:
	///
	/// - §7.3 says *unconditionally* that every ID in a leaf's
	///   `extensions` must be listed in `capabilities.extensions` — but a
	///   leaf carrying `application_id` (a default type) is *forbidden*
	///   from listing it. §7.2's own wording resolves it: "The types of
	///   any **non-default** extensions that appear ... MUST be included."
	///   Default types are exempt.
	/// - §11.1 says default proposal and extension types "need not be
	///   listed in RequiredCapabilities in order to be safely used", and a
	///   `required_capabilities` that *does* name one would be a
	///   requirement no §7.2-conforming leaf could ever satisfy. Default
	///   types are exempt there too. **Credential types are explicitly
	///   not exempt** — §11.1: "Note that this is not true for credential
	///   types."
	///
	/// The peers split on this (OpenMLS exempts default types, mls-rs
	/// does not), which is exactly the situation where the text, not a
	/// peer, decides.
	package static let defaultExtensionTypes: Set<ExtensionType> = [
		.init(.applicationID), .init(.ratchetTree), .init(.requiredCapabilities),
		.init(.externalPub), .init(.externalSenders),
	]
	package static let defaultProposalTypes: Set<ProposalType> = [
		.init(.add), .init(.update), .init(.remove), .init(.preSharedKey),
		.init(.reInit), .init(.externalInit), .init(.groupContextExtensions),
	]
}
