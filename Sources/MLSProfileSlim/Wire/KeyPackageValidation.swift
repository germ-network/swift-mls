import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSGroupEngine
import MLSVocabulary

extension MLS.Slim {
	/// Why a SlimKeyPackage's -01 §7.1/§7.2 authentication fails. Checks
	/// shared with RFC 9420 §10.1 throw the shared `MLS.GroupError` and
	/// `MLS.CryptoError` cases instead.
	public enum KeyPackageError: Error, Sendable, Equatable {
		/// The leaf has no `app_data_dictionary`, or it has no
		/// ``OuterKeyPackageHash`` component.
		case missingOuterKeyPackageHash
		/// The `app_data_dictionary` or the component does not decode,
		/// including a dictionary that repeats some other component.
		case malformedOuterKeyPackageHash
		/// The `app_data_dictionary` holds the component more than once.
		case duplicateOuterKeyPackageHash
		/// The component is not the hash of the KeyPackage's outer fields.
		case outerKeyPackageHashMismatch
		/// The leaf's Merkle inclusion proof does not reconstruct a root.
		case invalidMerkleProof
	}
}

extension MLS.Slim.ResolvedLeafNode {
	/// -01 §5.1's check of an `update` or `commit` leaf's own signature:
	/// `VerifyWithLabel("LeafNodeTBS")` over its ``MLS/Slim/LeafNodeTBS`` at
	/// `placement`. Throws `MLS.GroupError.wrongLeafNodeSource` for a
	/// `key_package` leaf.
	package func verifyLeafSignature(
		at placement: MLS.Slim.LeafNode.Placement,
		using provider: any MLS.CipherSuiteProvider
	) throws {
		if case .keyPackage = leafNode.source { throw MLS.GroupError.wrongLeafNodeSource }
		let valid = try MLS.verifyWithLabel(
			provider, publicKey: signatureKey, label: "LeafNodeTBS",
			content: try leafNode.toBeSigned(placement: placement).mlsEncoded(),
			signature: signature.data)
		guard valid else { throw MLS.CryptoError.signatureVerificationFailed }
	}

	/// -01 §5.1's check of a leaf placed at `leafIndex` of `groupID`: an
	/// `update` or `commit` leaf by its ``authentication``; a `key_package`
	/// leaf by ``verifyBatchSignature(version:cipherSuite:using:)`` under
	/// MLS 1.0 and `provider`'s suite, the group's. -01 §7.1 takes them from
	/// the enclosing KeyPackage, which a tree leaf no longer has, and RFC
	/// 9420 §12.1.1 made them the group's when it was added. That
	/// substitution is this package's reading, not the draft's.
	package func verify(
		inGroup groupID: Data, at leafIndex: MLS.LeafIndex,
		using provider: any MLS.CipherSuiteProvider
	) throws {
		switch leafNode.source {
		case .keyPackage:
			try verifyBatchSignature(
				version: .mls10, cipherSuite: provider.cipherSuite, using: provider)
		case .update, .commit:
			try authentication.verify(
				self, .inGroup(groupID: groupID, leafIndex: leafIndex), provider)
		}
	}

	/// The batch signature over the Merkle root this leaf's proof
	/// reconstructs, under `version` and `cipherSuite` (-01 §7.1, §7.3).
	/// A proof that reconstructs no root throws
	/// ``MLS/Slim/KeyPackageError/invalidMerkleProof``; a signature that
	/// does not verify, `MLS.CryptoError.signatureVerificationFailed`.
	package func verifyBatchSignature(
		version: MLS.ProtocolVersion, cipherSuite: MLS.CipherSuite,
		using provider: any MLS.CipherSuiteProvider
	) throws {
		guard case .keyPackage = leafNode.source, let proof = leafNode.proof else {
			throw MLS.GroupError.wrongLeafNodeSource
		}
		let root = try leafNode.reconstructedBatchRoot(using: provider)
		let batch = MLS.Slim.KeyPackageBatchTBS(
			version: version, cipherSuite: cipherSuite,
			signatureKeyRef: leafNode.signatureKeyRef, treeSize: proof.treeSize,
			merkleRoot: root)
		let valid = try MLS.verifyWithLabel(
			provider, publicKey: signatureKey,
			label: MLS.Slim.Draft01.SignatureLabel.keyPackageBatch,
			content: try batch.mlsEncoded(), signature: signature.data)
		guard valid else { throw MLS.CryptoError.signatureVerificationFailed }
	}
}

extension MLS.Slim.ResolvedKeyPackage {
	/// RFC 9420 §10.1 with -01 §7.3's exceptions, beyond the checks
	/// resolution already made: version and cipher suite against
	/// `groupContext`, RFC 9420 §7.3 leaf policy, the batch signature over the root
	/// the proof reconstructs (no outer or per-package signature exists),
	/// then every resolved HPKE key. Structure first, signatures next, keys last, as
	/// the RFC 9420 profile orders §10.1.
	package func validate(
		groupContext: MLS.GroupContext, roster: MLS.GroupEngine.LeafPolicyRoster,
		currentTime: UInt64?, using provider: any MLS.CipherSuiteProvider
	) throws {
		let outer = keyPackage.outerKeyPackage
		guard outer.version == groupContext.version else {
			throw MLS.GroupError.protocolVersionMismatch
		}
		guard outer.cipherSuite == groupContext.cipherSuite else {
			throw MLS.GroupError.cipherSuiteMismatch
		}
		try MLS.GroupEngine.validateLeafPolicy(
			leaf.view, in: .keyPackage, roster: roster, currentTime: currentTime,
			maxTotalLifetime: nil)
		try leaf.verifyBatchSignature(
			version: outer.version, cipherSuite: outer.cipherSuite, using: provider)
		if let initKey { try provider.validateHpkePublicKey(initKey) }
		if let encryptionKey = leaf.encryptionKey {
			try provider.validateHpkePublicKey(encryptionKey)
		}
	}
}

extension MLS.Slim.LeafNode {
	/// The Merkle root this `key_package` leaf's inclusion proof
	/// reconstructs (-01 §7.1). A proof that reconstructs none throws
	/// ``MLS/Slim/KeyPackageError/invalidMerkleProof``.
	func reconstructedBatchRoot(using provider: any MLS.CipherSuiteProvider) throws -> Data {
		guard let proof else { throw MLS.GroupError.wrongLeafNodeSource }
		do {
			return try MLS.Slim.KeyPackageMerkle.reconstructedRoot(
				from: proof,
				leafHash: toBeSigned(placement: .keyPackage).merkleLeafHash(
					using: provider),
				using: provider)
		} catch is MLS.Slim.KeyPackageMerkleError {
			throw MLS.Slim.KeyPackageError.invalidMerkleProof
		}
	}
}

extension MLS.Slim.KeyPackage {
	/// Every -01 §7/§7.1/§7.2 rule that needs no resolved object, so a
	/// package invalid on its face is rejected before anything is fetched.
	func validateStructure(using provider: any MLS.CipherSuiteProvider) throws {
		guard outerKeyPackage.version == .mls10 else {
			throw MLS.GroupError.protocolVersionMismatch
		}
		guard outerKeyPackage.cipherSuite == provider.cipherSuite else {
			throw MLS.GroupError.cipherSuiteMismatch
		}
		guard case .keyPackage = leafNode.source else {
			throw MLS.GroupError.wrongLeafNodeSource
		}
		guard outerKeyPackage.initKeyRef != leafNode.encryptionKeyRef else {
			throw MLS.GroupError.keyPackageInitKeyReused
		}
		let outerHash = try leafNode.outerKeyPackageHash()
		guard outerHash == (try .compute(for: outerKeyPackage, using: provider)) else {
			throw MLS.Slim.KeyPackageError.outerKeyPackageHashMismatch
		}
		_ = try leafNode.reconstructedBatchRoot(using: provider)
	}
}

extension MLS.Slim.LeafNode {
	/// The one ``MLS/Slim/OuterKeyPackageHash`` component of this leaf's
	/// `app_data_dictionary` (-01 §7.2).
	fileprivate func outerKeyPackageHash() throws -> MLS.Slim.OuterKeyPackageHash {
		let id = MLS.Slim.Draft01.ComponentID.outerKeyPackageHash
		guard let ext = extensions.first(where: { $0.type == appDataDictionaryType }) else {
			throw MLS.Slim.KeyPackageError.missingOuterKeyPackageHash
		}
		let dictionary: MLS.Extensions.AppDataDictionary
		do {
			dictionary = try MLS.Extensions.AppDataDictionary(mlsEncoded: ext.data)
		} catch MLS.Extensions.AppDataDictionary.WireError.duplicate(id) {
			throw MLS.Slim.KeyPackageError.duplicateOuterKeyPackageHash
		} catch {
			throw MLS.Slim.KeyPackageError.malformedOuterKeyPackageHash
		}
		guard let value = dictionary.components[id] else {
			throw MLS.Slim.KeyPackageError.missingOuterKeyPackageHash
		}
		do {
			return try MLS.Slim.OuterKeyPackageHash(mlsEncoded: value)
		} catch {
			throw MLS.Slim.KeyPackageError.malformedOuterKeyPackageHash
		}
	}
}
