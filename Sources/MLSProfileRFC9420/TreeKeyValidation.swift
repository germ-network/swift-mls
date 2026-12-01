import MLSCodec
import MLSCrypto
import MLSTreeKEM
import MLSTreeMath

extension MLS.TreeKEM.RatchetTree where Slot == MLS.HpkePublicKey {
	/// The encryption key of every non-blank node, leaf and parent, in
	/// node-index order.
	package func nonBlankNodeKeys() -> [MLS.HpkePublicKey] {
		(0..<serializedNodeCount).compactMap { i in
			if MLS.TreeMath.isLeaf(i) {
				leaf(at: .init(value: i / 2))?.encryptionKey
			} else {
				parent(at: i)?.encryptionKey
			}
		}
	}

	/// Every non-blank node's key, leaf and parent, passes the suite's
	/// `validateHpkePublicKey`: one provider call per non-blank node.
	/// Library policy, not an RFC 9420 requirement -- see
	/// `MLS.CipherSuiteProvider.validateHpkePublicKey`.
	package func validateEncryptionKeys(_ provider: any MLS.CipherSuiteProvider) throws {
		for key in nonBlankNodeKeys() { try provider.validateHpkePublicKey(key) }
	}
}
