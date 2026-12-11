import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary

extension MLS {
	/// Group mechanism shared by every profile, written once over a
	/// `GroupProjection`. Package-only: each profile's public types wrap it.
	package enum GroupEngine {}
}

extension MLS.GroupEngine {
	/// What the engine needs to know about one profile's wire types. The engine
	/// never inspects a profile type except through these requirements.
	package protocol GroupProjection {
		associatedtype Proposal
		associatedtype Leaf
		associatedtype KeyPackage
		associatedtype Slot: MLS.TreeKEM.NodeKeySlot

		/// The rule set a proposal falls under. A profile may classify a
		/// non-default proposal type as an add or an update, so that it edits
		/// the tree under the standard rules for that shape.
		static func kind(of proposal: Proposal) -> ProposalKind<Leaf, KeyPackage>

		/// The proposal's wire type. RFC 9420 §12.2's non-default-type support
		/// rule judges this type, whatever `kind(of:)` returns.
		static func proposalType(of proposal: Proposal) -> MLS.ProposalType

		/// The encoded record and its resolved view for an entering leaf.
		static func storage(for leaf: Leaf) throws -> (
			record: MLS.TreeKEM.LeafRecord<Slot>, view: LeafView<Slot>
		)

		/// A proposed leaf as it is in memory. Not the same as viewing its
		/// record: an encoding round trip may rewrite a non-canonical credential.
		static func view(of leaf: Leaf) -> LeafView<Slot>

		/// The leaf's signature only, for a leaf proposed at `leafIndex` of
		/// `groupID`. The engine validates the leaf's key itself, after this.
		static func verifyLeaf(
			_ leaf: Leaf, groupID: Data, leafIndex: MLS.LeafIndex,
			provider: any MLS.CipherSuiteProvider
		) throws

		/// The HPKE key a proposed or path leaf's slot commits to, or nil if
		/// unresolved.
		static func encryptionKey(of leaf: Leaf) -> MLS.HpkePublicKey?

		/// Which tree hash the provisional GroupContext carries when a commit's
		/// path secrets are encrypted to it, the same for every commit in the
		/// profile.
		static var pathEncryptionContext: PathEncryptionContext { get }

		/// Every check RFC 9420 §10.1 asks of a KeyPackage in an Add proposal.
		static func validateKeyPackage(
			_ keyPackage: KeyPackage, groupContext: MLS.GroupContext,
			roster: LeafPolicyRoster, currentTime: UInt64?,
			provider: any MLS.CipherSuiteProvider
		) throws
	}

	package enum ProposalKind<Leaf, KeyPackage> {
		case add(KeyPackage, leaf: Leaf)
		/// Replaces the sender's own leaf.
		case update(Leaf)
		case remove(MLS.LeafIndex)
		case preSharedKey(MLS.PreSharedKeyIdentifier)
		case groupContextExtensions([MLS.Extension])
		case appDataUpdate(MLS.Extensions.AppDataUpdate)
		/// No list rule here; commit processing rejects it separately.
		case reInit
		case externalInit
		/// A body the engine neither validates nor applies; its type is
		/// `proposalType(of:)`.
		case custom(body: Data)
	}

	/// The fields of a leaf that RFC 9420 §7.3 policy and the roster read,
	/// with the credential already resolved.
	package struct LeafView<Slot: MLS.TreeKEM.NodeKeySlot>: Equatable {
		package var encryptionKey: Slot
		package var signatureKey: MLS.SignaturePublicKey
		package var credential: MLS.Credential
		package var capabilities: MLS.Capabilities
		package var source: MLS.LeafNodeSource
		package var extensions: [MLS.Extension]

		package init(
			encryptionKey: Slot, signatureKey: MLS.SignaturePublicKey,
			credential: MLS.Credential, capabilities: MLS.Capabilities,
			source: MLS.LeafNodeSource, extensions: [MLS.Extension]
		) {
			self.encryptionKey = encryptionKey
			self.signatureKey = signatureKey
			self.credential = credential
			self.capabilities = capabilities
			self.source = source
			self.extensions = extensions
		}
	}

	/// The group a leaf must fit under RFC 9420 §7.3.
	package struct LeafPolicyRoster {
		package var groupRequirements: MLS.RequiredCapabilities?
		package var memberCredentialTypes: Set<MLS.CredentialType>
		package var memberCapabilities: [MLS.Capabilities]

		package init(
			groupRequirements: MLS.RequiredCapabilities?,
			memberCredentialTypes: Set<MLS.CredentialType>,
			memberCapabilities: [MLS.Capabilities]
		) {
			self.groupRequirements = groupRequirements
			self.memberCredentialTypes = memberCredentialTypes
			self.memberCapabilities = memberCapabilities
		}
	}

	/// Where a leaf under §7.3 policy was found.
	package enum LeafPolicyContext<Slot: MLS.TreeKEM.NodeKeySlot> {
		case keyPackage
		/// In an Update replacing a leaf whose encryption key was `replacedKey`.
		case updateProposal(replacedKey: Slot)
		case commitUpdatePath
		case treeWalk
	}
}

extension MLS.GroupEngine.GroupProjection {
	package static var pathEncryptionContext: MLS.GroupEngine.PathEncryptionContext {
		.rfc9420
	}
}
