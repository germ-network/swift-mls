import Foundation
import MLSCodec
import MLSGroupEngine
import MLSVocabulary

extension MLS.RFC9420 {
	public typealias ExtensionType = MLS.ExtensionType
	public typealias KnownExtensionType = MLS.KnownExtensionType
	public typealias Extension = MLS.Extension
	public typealias Lifetime = MLS.Lifetime
	public typealias LifetimeCheck = MLS.LifetimeCheck
	public typealias WireError = MLS.WireError
	public typealias ProposalType = MLS.ProposalType
	public typealias KnownProposalType = MLS.KnownProposalType
	public typealias Capabilities = MLS.Capabilities
	public typealias RequiredCapabilities = MLS.RequiredCapabilities
	public typealias GroupError = MLS.GroupError
	public typealias CommitRejection = MLS.CommitRejection
	public typealias GroupContext = MLS.GroupContext
	public typealias LeafNodeSource = MLS.LeafNodeSource
	public typealias GroupSecrets = MLS.GroupSecrets
	public typealias SignatureRole = MLS.SignatureRole
	public typealias SigningRequest = MLS.SigningRequest
	// Spelled out over this namespace's own `SigningRequest` rather than as
	// `MLS.SigningClosure`: Swift 6.2 rejects a public signature whose
	// function-type alias expands to a type from a module the file doesn't
	// import, and clients shouldn't have to import MLSVocabulary, which has
	// no library product.
	public typealias SigningClosure = (SigningRequest) throws -> Data
	public typealias NewSigningIdentity = MLS.NewSigningIdentity
	public typealias PSKType = MLS.PSKType
	public typealias ResumptionPSKUsage = MLS.ResumptionPSKUsage
	public typealias ResumptionPSK = MLS.ResumptionPSK
	public typealias PreSharedKeyIdentifier = MLS.PreSharedKeyIdentifier
	public typealias ExternalInitProposal = MLS.ExternalInitProposal
	public typealias ReInitProposal = MLS.ReInitProposal
	/// A local client's membership in a group; a `Group` holds its core plus one
	/// membership.
	public typealias LocalClient = MLS.LocalClient
	typealias Membership = MLS.LocalClient
	public typealias CredentialPresentation = MLS.CredentialPresentation
	public typealias CommitEffect = MLS.CommitEffect
	public typealias CommitEffects = MLS.CommitEffects
}

extension MLS.RFC9420.Group {
	public typealias EpochSecrets = MLS.EpochSecrets
	public typealias RetentionPolicy = MLS.RetentionPolicy
}

extension MLS.RFC9420.Credential {
	public var credentialType: MLS.RFC9420.CredentialType {
		switch self {
		case .basic: MLS.RFC9420.CredentialType(.basic)
		case .other(let type, _): type
		}
	}
}

extension [MLS.RFC9420.Extension] {
	/// The decoded `required_capabilities` extension, or nil if absent.
	public func requiredCapabilities() throws -> MLS.RFC9420.RequiredCapabilities? {
		try MLS.GroupEngine.requiredCapabilities(in: self)
	}
}

extension MLS.RFC9420 {
	public typealias RosterEntry = MLS.RosterEntry
}

extension MLS.RFC9420.Group {
	public typealias CommitRandomness = MLS.CommitRandomness
}
