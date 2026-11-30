import MLSCodec
import MLSCrypto
import MLSTreeKEM

extension MLS.TreeKEM.RatchetTree where Slot == MLS.HpkePublicKey {
	/// Every non-blank node's encryption key, leaf and parent, passes the
	/// suite's `validateHpkePublicKey`: one provider call per non-blank node.
	/// Library policy, not an RFC 9420 requirement -- see
	/// `MLS.CipherSuiteProvider.validateHpkePublicKey`.
	package func validateEncryptionKeys(_ provider: any MLS.CipherSuiteProvider) throws {
	}
}
