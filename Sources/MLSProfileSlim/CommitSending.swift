import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSGroupEngine
import MLSTreeMath
import MLSVocabulary
import SecretBytes

extension MLS.Slim.Group {
	/// Builds and frames a commit over `proposals` without changing `self`.
	///
	/// - `proposals` are by value or by reference; each reference must name a
	///   proposal in `verifiedProposals` framed in this group and epoch
	///   (`referencedProposalWrongEpoch` / `wrongGroup` otherwise). `carrier` holds the objects the
	///   by-value proposals reference (for example an Add's KeyPackage carrier).
	/// - `randomness` nil sends a commit without a path, which throws
	///   `pathRequired` when the proposal list requires one.
	/// - `newIdentity` rotates this member's credential and signature key in
	///   the path's leaf; `sign` is asked for the leaf signature under the new
	///   key and the framing signature under the current one.
	/// - The framing signature is always present: a `signature_ref` whose bytes
	///   go in the returned carrier for `.clear`, inline for `.encrypted`.
	///
	/// The returned group is the old epoch with any spent handshake
	/// generation; the epoch advance is `SentCommit.pending`. A copath key
	/// this member does not hold throws ``MLS/Slim/UnresolvedReferences``
	/// naming it. Defaulted parameters precede `sign` and `randomness`,
	/// following the RFC 9420 profile's `committing`.
	public func committing(
		_ provider: any MLS.CipherSuiteProvider,
		proposals: [MLS.Slim.ProposalOrRef] = [],
		verifiedProposals: [MLS.Slim.VerifiedProposal] = [],
		carrier: MLS.Slim.LargeObjectCarrier = .init(),
		sign: MLS.SigningClosure,
		randomness: MLS.Slim.CommitRandomness?,
		lifetimeCheck: MLS.LifetimeCheck,
		framing: MLS.Slim.Envelope = .encrypted,
		reuseGuard: MLS.Framing.ReuseGuard? = nil,
		paddingLength: Int = 0,
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil },
		newIdentity: MLS.NewSigningIdentity? = nil
	) throws -> MLS.Slim.Transition<MLS.Slim.SentCommit> {
		fatalError("unimplemented")
	}

	/// Frames `proposal` from this member. A private proposal spends a
	/// handshake generation, so the returned group must be adopted. An
	/// Update goes through ``proposingUpdate(_:encryptionKey:sign:framing:reuseGuard:paddingLength:newIdentity:)``,
	/// which keeps its secret key; `.update` here throws
	/// `migratedUpdateHasNoPendingSecret` (no retained secret for the leaf), `.reInit` throws `unsupportedReInit`
	/// and `.externalInit` throws `externalInitInRegularCommit`.
	public func proposing(
		_ provider: any MLS.CipherSuiteProvider,
		_ proposal: MLS.Slim.Proposal,
		carrier: MLS.Slim.LargeObjectCarrier = .init(),
		sign: MLS.SigningClosure,
		framing: MLS.Slim.Envelope = .encrypted,
		reuseGuard: MLS.Framing.ReuseGuard? = nil,
		paddingLength: Int = 0
	) throws -> MLS.Slim.Transition<MLS.Slim.SentProposal> {
		fatalError("unimplemented")
	}

	/// Proposes replacing this member's leaf with one under
	/// `encryptionKey`, optionally rotating to `newIdentity`. The secret key is
	/// kept in the returned group until a commit applies the update.
	public func proposingUpdate(
		_ provider: any MLS.CipherSuiteProvider,
		encryptionKey: (secretKey: MLS.HpkeSecretKey, publicKey: MLS.HpkePublicKey),
		sign: MLS.SigningClosure,
		framing: MLS.Slim.Envelope = .encrypted,
		reuseGuard: MLS.Framing.ReuseGuard? = nil,
		paddingLength: Int = 0,
		newIdentity: MLS.NewSigningIdentity? = nil
	) throws -> MLS.Slim.Transition<MLS.Slim.SentProposal> {
		fatalError("unimplemented")
	}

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
		fatalError("unimplemented")
	}
}
