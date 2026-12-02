import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSGroupEngine
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes

extension MLS.Slim.Group {
	/// Processes a commit. Cheap authenticity checks run first: group and
	/// epoch, then the membership tag of a public commit or the AEAD and
	/// inline signature of a private one. Then -01 §9.5: resolve the
	/// references (path HPKE keys optional), verify a public commit's
	/// referenced signature, validate the proposals, decrypt this member's
	/// path secret, check the derived keys against the path's references,
	/// and verify the confirmation tag.
	///
	/// - A public commit with an unresolvable reference throws
	///   ``MLS/Slim/UnresolvedReferences``; resubmit it with more objects.
	/// - A private commit with an unresolvable reference returns
	///   `.unresolved`: its key is spent, so retry with
	///   ``validating(_:held:carrier:verifiedProposals:psk:lifetimeCheck:)``.
	///   The ciphertext this member decrypts is located only after the
	///   proposals apply, so a missing ciphertext is reported in a later round
	///   than other missing objects.
	/// - A message that is not a commit throws `notACommit`; a message that is
	///   not authentic for this group's epoch throws.
	/// - An authentic commit that fails validation returns `.rejected`.
	///
	/// `verifiedProposals` supplies the proposals the commit names by
	/// reference; one framed in another group or epoch throws
	/// `referencedProposalWrongEpoch` or `wrongGroup`. The
	/// group's post-commit check, if any, runs after the confirmation tag
	/// verifies, on this entry and on the held retry.
	public func validating(
		_ provider: any MLS.CipherSuiteProvider,
		commit message: MLS.Slim.Message,
		carrier: MLS.Slim.LargeObjectCarrier = .init(),
		verifiedProposals: [MLS.Slim.VerifiedProposal] = [],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil },
		lifetimeCheck: MLS.LifetimeCheck
	) throws -> MLS.Slim.Transition<MLS.Slim.CommitValidation> {
		fatalError("unimplemented")
	}

	/// Retries a private commit that returned `.unresolved`, with a carrier
	/// holding the missing objects. Its framing was verified when it opened,
	/// so nothing is spent here and there is no group to adopt. Throws
	/// `wrongGroup` or `wrongEpoch` when `message` was opened in another group
	/// or epoch than `self`'s, and `notACommit` for a held proposal, before
	/// resolving anything.
	public func validating(
		_ provider: any MLS.CipherSuiteProvider,
		held message: MLS.Slim.UnresolvedMessage,
		carrier: MLS.Slim.LargeObjectCarrier,
		verifiedProposals: [MLS.Slim.VerifiedProposal] = [],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil },
		lifetimeCheck: MLS.LifetimeCheck
	) throws -> MLS.Slim.CommitValidation {
		fatalError("unimplemented")
	}

	/// Verifies a proposal message and resolves what it references, for a
	/// later commit by reference. A private proposal spends a generation; if
	/// its references cannot be resolved it returns `.unresolved`, and a
	/// public one throws ``MLS/Slim/UnresolvedReferences``. A message that is
	/// not a proposal throws `notAProposal`.
	public func verifying(
		_ provider: any MLS.CipherSuiteProvider,
		proposal message: MLS.Slim.Message,
		carrier: MLS.Slim.LargeObjectCarrier = .init()
	) throws -> MLS.Slim.Transition<MLS.Slim.ProposalVerification> {
		fatalError("unimplemented")
	}

	/// Retries a private proposal that returned `.unresolved`. Throws
	/// `wrongGroup` or `wrongEpoch` for a message opened in another group or
	/// epoch, and `notAProposal` for a held commit, before resolving anything.
	public func verifying(
		_ provider: any MLS.CipherSuiteProvider,
		held message: MLS.Slim.UnresolvedMessage,
		carrier: MLS.Slim.LargeObjectCarrier
	) throws -> MLS.Slim.ProposalVerification {
		fatalError("unimplemented")
	}

	/// Decrypts and verifies an application message. Throws
	/// `wrongContentType` for a proposal or commit; route those to
	/// ``verifying(_:proposal:carrier:)`` and
	/// ``validating(_:commit:carrier:verifiedProposals:psk:lifetimeCheck:)``.
	public func unprotecting(
		_ provider: any MLS.CipherSuiteProvider,
		_ message: MLS.PrivateMessage
	) throws -> MLS.Slim.Transition<MLS.Slim.Unprotected> {
		fatalError("unimplemented")
	}

	/// ``unprotecting(_:_:)`` adopted in place.
	@discardableResult
	public mutating func unprotect(
		_ provider: any MLS.CipherSuiteProvider,
		message: MLS.PrivateMessage
	) throws -> MLS.Slim.Unprotected {
		let transition = try unprotecting(provider, message)
		self = transition.group
		return transition.output
	}
}
