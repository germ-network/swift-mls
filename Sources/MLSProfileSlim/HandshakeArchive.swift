import MLSCodec
import MLSCrypto
import MLSVocabulary
import SecretBytes

extension MLS.Slim.CommitValidation {
	public borrowing func archive() throws -> SecretArchive? {
		fatalError("unimplemented")
	}
}

extension MLS.Slim.ProposalVerification {
	public func archive() throws -> SecretArchive? {
		fatalError("unimplemented")
	}
}

extension MLS.Slim.VerifiedProposal {
	public func archive() throws -> SecretArchive {
		fatalError("unimplemented")
	}
}

extension MLS.Slim.Group {
	public func validating(
		_ provider: any MLS.CipherSuiteProvider,
		archived commit: SecretArchive,
		carrier: MLS.Slim.LargeObjectCarrier,
		verifiedProposals: [MLS.Slim.VerifiedProposal] = [],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil }
	) throws -> MLS.Slim.CommitValidation {
		fatalError("unimplemented")
	}

	public func verifying(
		_ provider: any MLS.CipherSuiteProvider,
		archived proposal: SecretArchive,
		carrier: MLS.Slim.LargeObjectCarrier
	) throws -> MLS.Slim.ProposalVerification {
		fatalError("unimplemented")
	}
}
