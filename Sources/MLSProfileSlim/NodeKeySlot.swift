import MLSCodec
import MLSCrypto
import MLSTreeKEM

/// A Slim tree commits to a node key by its `HPKEPublicKeyRef`, so tree and
/// parent hashes run over the -01 §5.2 `SlimParentNode` and
/// `SlimParentHashInput` encodings.
extension MLS.Slim.Ref: MLS.TreeKEM.NodeKeySlot where Object == MLS.HpkePublicKey {
	package static func commitment(
		to key: MLS.HpkePublicKey, _ provider: any MLS.CipherSuiteProvider
	) throws -> MLS.Slim.HPKEPublicKeyRef {
		try compute(for: key, using: provider)
	}
}
