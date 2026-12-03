import Foundation
import MLSCodec
import MLSCrypto
import MLSKeySchedule
import MLSVocabulary
import SecretBytes

extension MLS.Slim.Group {
	/// Decrypts the entry of `secrets` meant for this joiner: the
	/// `encrypted_group_secrets` plaintext (a TLS `GroupSecrets`), or nil if
	/// the entry is not this joiner's. `context` is the HPKE context -01 §8.3
	/// assigns; `ownLeaf` is the joiner's leaf when the GroupInfo is in the
	/// clear, nil when it is still encrypted.
	package typealias RecipientDecryptor =
		(
			_ entry: MLS.Slim.EncryptedGroupSecrets, _ context: Data,
			_ ownLeaf: MLS.LeafIndex?
		) throws -> Data?

	/// Joins the group `welcome` describes (-01 §8; RFC 9420 §12.4.3.1).
	///
	/// - `carrier` holds the large objects the Welcome's GroupInfo and tree
	///   reference. HPKE keys outside this member's copath may be missing
	///   (-01 §8.1 basic processing); supply them later, before a commit with
	///   an update path.
	/// - `keyPackage` is the joiner's own, `initSecretKey` the private half of
	///   its init key and `leafSecretKey` of its leaf encryption key.
	/// - Throws ``MLS/Slim/UnresolvedReferences`` when an object it needs is
	///   missing. Nothing is consumed: retry with a fuller carrier. Delete
	///   `initSecretKey` only once a join succeeds.
	/// - A Welcome without `group_info` throws
	///   ``MLS/Slim/WireRuleError/groupInfoAbsent``.
	public static func joining(
		_ provider: any MLS.CipherSuiteProvider,
		welcome: MLS.Slim.Welcome,
		carrier: MLS.Slim.LargeObjectCarrier,
		keyPackage: MLS.Slim.KeyPackage,
		initSecretKey: MLS.HpkeSecretKey,
		leafSecretKey: MLS.HpkeSecretKey,
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil }
	) throws -> MLS.Slim.Group {
		try joining(
			provider, welcome: welcome, carrier: carrier, keyPackage: keyPackage,
			initSecretKey: initSecretKey, leafSecretKey: leafSecretKey, psk: psk,
			recipientDecryptor: nil, leafAuthentication: .standard,
			classifier: .opaque, postJoinCheck: nil, postCommitCheck: nil)
	}

	/// ``joining(_:welcome:carrier:keyPackage:initSecretKey:leafSecretKey:psk:)``
	/// with the package hooks. A nil `recipientDecryptor` decrypts the
	/// `slim_key_package_ref` entry naming `keyPackage` with `initSecretKey`
	/// and the `leaf_node_index` entry naming the joiner's leaf with
	/// `leafSecretKey`.
	package static func joining(
		_ provider: any MLS.CipherSuiteProvider,
		welcome: MLS.Slim.Welcome,
		carrier: MLS.Slim.LargeObjectCarrier,
		keyPackage: MLS.Slim.KeyPackage,
		initSecretKey: MLS.HpkeSecretKey,
		leafSecretKey: MLS.HpkeSecretKey,
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes?,
		recipientDecryptor: RecipientDecryptor?,
		leafAuthentication: MLS.Slim.LeafAuthentication,
		classifier: MLS.Slim.CustomProposalClassifier,
		postJoinCheck: StateCheck?,
		postCommitCheck: StateCheck?
	) throws -> MLS.Slim.Group {
		fatalError("unimplemented: contract")
	}
}
