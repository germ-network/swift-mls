import MLSCodec
import MLSCrypto

extension MLS.TreeKEM {
	/// The value a tree node's encryption-key slot holds: a commitment to
	/// an HPKE public key, which is what the tree hash and parent hash
	/// cover. A profile may commit to a key by a reference rather than the
	/// key itself, so the tree never holds a value that can be sealed to:
	/// a real key enters only through `finishCommitPath`'s lookup, and is
	/// used only after `commitment(to:)` of it equals the slot.
	package protocol NodeKeySlot: MLSCodable, Hashable, Sendable {
		static func commitment(
			to key: MLS.HpkePublicKey, _ provider: any MLS.CipherSuiteProvider
		) throws -> Self
	}
}

/// RFC 9420 commits to a node key by the key itself.
extension MLS.HpkePublicKey: MLS.TreeKEM.NodeKeySlot {
	package static func commitment(
		to key: MLS.HpkePublicKey, _ provider: any MLS.CipherSuiteProvider
	) throws -> MLS.HpkePublicKey {
		key
	}
}
