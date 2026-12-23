import MLSCodec
import MLSCrypto
import MLSVocabulary
import SecretBytes

extension MLS.RFC9420.CommitValidation {
	public borrowing func archive() throws -> SecretArchive? {
		fatalError("unimplemented")
	}
}

extension MLS.RFC9420.VerifiedProposal {
	public func archive() throws -> SecretArchive {
		fatalError("unimplemented")
	}
}

extension MLS.RFC9420.Group {
	public func validating(
		_ provider: any MLS.CipherSuiteProvider,
		archived commit: SecretArchive,
		proposals: MLS.RFC9420.ProposalStore,
		psk: (MLS.RFC9420.PreSharedKeyIdentifier) throws -> SecretBytes?
	) throws -> MLS.RFC9420.CommitValidation {
		fatalError("unimplemented")
	}

	public func verifying(
		_ provider: any MLS.CipherSuiteProvider,
		archived proposal: SecretArchive
	) throws -> MLS.RFC9420.VerifiedProposal {
		fatalError("unimplemented")
	}
}
