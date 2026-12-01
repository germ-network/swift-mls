import MLSCodec
import MLSCrypto
import MLSTreeKEM
import MLSTreeMath

extension MLS.TreeKEM.RatchetTree where Slot == MLS.HpkePublicKey {
	/// Every non-blank node's encryption key, leaf and parent, passes the
	/// suite's `validateHpkePublicKey`: one provider call per non-blank node.
	/// Library policy, not an RFC 9420 requirement -- see
	/// `MLS.CipherSuiteProvider.validateHpkePublicKey`.
	package func validateEncryptionKeys(_ provider: any MLS.CipherSuiteProvider) throws {
		for i in 0..<serializedNodeCount {
			if MLS.TreeMath.isLeaf(i) {
				if let record = leaf(at: .init(value: i / 2)) {
					try provider.validateHpkePublicKey(record.encryptionKey)
				}
			} else if let parentNode = parent(at: i) {
				try provider.validateHpkePublicKey(parentNode.encryptionKey)
			}
		}
	}
}
