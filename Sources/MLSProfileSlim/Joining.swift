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
	///   reference. HPKE public keys may be missing (-01 §8.1 basic
	///   processing); supply them with ``supply(_:using:)`` before a commit
	///   with an update path.
	/// - `psk` resolves the Welcome's external and application-resumption
	///   PSKs. It runs before the GroupInfo signature is verified.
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
		typealias Slim = MLS.Slim
		guard let welcomeInfo = welcome.groupInfo else {
			throw Slim.WireRuleError.groupInfoAbsent
		}
		let suite = keyPackage.outerKeyPackage.cipherSuite
		guard welcome.cipherSuite == suite, suite == provider.cipherSuite else {
			throw MLS.GroupError.cipherSuiteMismatch
		}

		var clearInfo: (info: Slim.GroupInfo, nodes: [Slim.Node?], leaf: MLS.LeafIndex)?
		let entryContext: Data
		switch welcomeInfo {
		case .plaintext(let info):
			let nodes = try ratchetTree(of: info)
			clearInfo = (info, nodes, try ownLeaf(of: keyPackage, in: nodes))
			// The sender encrypted to its own encoding of this GroupInfo, so a
			// GroupInfo that does not re-encode to the same bytes fails to
			// decrypt.
			var writer = MLS.Writer()
			try info.encode(in: .clear, to: &writer)
			entryContext = writer.data
		case .encrypted(let sealed):
			entryContext = sealed
		}

		let decrypt =
			try recipientDecryptor
			?? defaultRecipientDecryptor(
				provider, keyPackage: keyPackage, initSecretKey: initSecretKey,
				leafSecretKey: leafSecretKey)
		var opened: Data?
		for entry in welcome.secrets {
			opened = try decrypt(entry, entryContext, clearInfo?.leaf)
			if opened != nil { break }
		}
		guard let opened else { throw MLS.GroupError.noMatchingWelcomeSecret }
		let secrets = try MLS.GroupSecrets(mlsEncoded: opened)
		let pskSecret = try pskSecret(of: secrets.psks, provider, psk: psk)

		let info: Slim.GroupInfo
		let nodes: [Slim.Node?]
		let myLeafIndex: MLS.LeafIndex
		if let clearInfo {
			(info, nodes, myLeafIndex) = clearInfo
		} else if case .encrypted(let sealed) = welcomeInfo {
			let epochSeed = try provider.kdfExtractSecret(
				salt: secrets.joinerSecret, ikm: pskSecret)
			let (key, nonce) = try MLS.KeySchedule.welcomeKeyNonce(
				provider,
				welcomeSecret: try MLS.deriveSecretSecret(
					provider, secret: epochSeed, label: "welcome"))
			var reader = MLS.Reader(
				try provider.aeadOpen(
					key: key, nonce: nonce, aad: nil, ciphertext: sealed))
			info = try Slim.GroupInfo.decode(in: .encrypted, from: &reader)
			try reader.finish()
			nodes = try ratchetTree(of: info)
			myLeafIndex = try ownLeaf(of: keyPackage, in: nodes)
		} else {
			preconditionFailure("a plaintext GroupInfo was handled above")
		}

		let context = info.groupContext
		try context.requireEpoch(below: MLS.GroupContext.joinEpochLimit)
		guard context.cipherSuite == suite else { throw MLS.GroupError.cipherSuiteMismatch }
		guard context.version == keyPackage.outerKeyPackage.version else {
			throw MLS.GroupError.protocolVersionMismatch
		}

		try verifySignature(of: info, nodes: nodes, carrier: carrier, provider)

		return try makeJoined(
			provider, context: context, tree: nodes, carrier: carrier,
			signer: info.signer, myLeafIndex: myLeafIndex, leafSecretKey: leafSecretKey,
			joinerSecret: secrets.joinerSecret, pskSecret: pskSecret,
			pathSecret: secrets.pathSecret, confirmationTag: info.confirmationTag,
			leafAuthentication: leafAuthentication, classifier: classifier,
			postJoinCheck: postJoinCheck, postCommitCheck: postCommitCheck)
	}

	private static func defaultRecipientDecryptor(
		_ provider: any MLS.CipherSuiteProvider, keyPackage: MLS.Slim.KeyPackage,
		initSecretKey: MLS.HpkeSecretKey, leafSecretKey: MLS.HpkeSecretKey
	) throws -> RecipientDecryptor {
		let ref = try MLS.Slim.KeyPackageRef.compute(for: keyPackage, using: provider)
		return { entry, context, ownLeaf in
			let key: MLS.HpkeSecretKey
			switch entry.recipient {
			case .keyPackageRef(let named) where named == ref: key = initSecretKey
			case .leafNodeIndex(let index) where index == ownLeaf: key = leafSecretKey
			default: return nil
			}
			return try MLS.decryptWithLabel(
				provider, privateKey: key, label: "Welcome", context: context,
				enc: entry.encryptedGroupSecrets.kemOutput,
				ciphertext: entry.encryptedGroupSecrets.ciphertext)
		}
	}

	private static func ratchetTree(of info: MLS.Slim.GroupInfo) throws -> [MLS.Slim.Node?] {
		guard
			let tree = info.extensions.first(where: {
				$0.type == MLS.Slim.Draft01.ExtensionType.slimRatchetTree
			})
		else { throw MLS.GroupError.missingRatchetTree }
		return try MLS.Slim.decodeRatchetTree(tree.data)
	}

	/// The leaf of `nodes` byte-equal to the joiner's KeyPackage leaf.
	private static func ownLeaf(
		of keyPackage: MLS.Slim.KeyPackage, in nodes: [MLS.Slim.Node?]
	) throws -> MLS.LeafIndex {
		guard
			let position = nodes.firstIndex(where: {
				if case .leaf(let leaf) = $0 { return leaf == keyPackage.leafNode }
				return false
			})
		else { throw MLS.GroupError.ownLeafNotFound }
		return MLS.LeafIndex(value: UInt32(position / 2))
	}

	/// RFC 9420 §12.4.3.1's PSK rules, with the Welcome's PSKs resolved
	/// through `psk`. A resumption PSK of usage reinit or branch is refused
	/// as unsupported, after the structural check that it is the only one.
	private static func pskSecret(
		of ids: [MLS.PreSharedKeyIdentifier], _ provider: any MLS.CipherSuiteProvider,
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes?
	) throws -> SecretBytes {
		func isReinitOrBranch(_ id: MLS.PreSharedKeyIdentifier) -> Bool {
			if case .resumption(let resumption, _) = id {
				return resumption.usage == .reinit || resumption.usage == .branch
			}
			return false
		}
		guard ids.filter(isReinitOrBranch).count <= 1 else {
			throw MLS.GroupError.resumptionPSKNotSole
		}
		var resolved: [(encodedID: Data, psk: SecretBytes)] = []
		for id in ids {
			if isReinitOrBranch(id) { throw MLS.GroupError.unsupportedResumptionUsage }
			guard let secret = try psk(id) else {
				throw MLS.GroupError.unresolvedPreSharedKey
			}
			resolved.append((try id.mlsEncoded(), secret))
		}
		return try MLS.KeySchedule.pskSecret(provider, psks: resolved)
	}

	/// Verifies the GroupInfo signature under its signer's leaf. Everything
	/// still missing, the signature and the tree's objects, is reported in
	/// one ``MLS/Slim/UnresolvedReferences``.
	private static func verifySignature(
		of info: MLS.Slim.GroupInfo, nodes: [MLS.Slim.Node?],
		carrier: MLS.Slim.LargeObjectCarrier, _ provider: any MLS.CipherSuiteProvider
	) throws {
		let signerNode = Int(info.signer.value).multipliedReportingOverflow(by: 2)
		guard !signerNode.overflow, signerNode.partialValue < nodes.count,
			case .leaf? = nodes[signerNode.partialValue]
		else { throw MLS.GroupError.blankSignerLeaf }

		var resolver = MLS.Slim.LargeObjectResolver()
		try resolver.add(carrier, using: provider)
		var missing: Set<MLS.Slim.ReferenceID> = []
		var signature: MLS.Slim.Signature?
		switch info.signature {
		case .signature(let inline): signature = inline
		case .signatureRef(let ref):
			switch resolver.resolve(ref, using: provider) {
			case .resolved(let found): signature = found
			case .unresolved: missing.insert(MLS.Slim.ReferenceID(ref))
			case .invalid(let error): throw error
			}
		}
		var signatureKey: MLS.SignaturePublicKey?
		do {
			// Only the signer's key is needed here; makeJoined authenticates every
			// leaf once the signature has verified.
			signatureKey = try resolvedTree(
				nodes, from: resolver, using: provider,
				authentication: .init { _, _, _ in }
			).leaves.first { $0.index == info.signer }?.leaf.signatureKey
		} catch let error as MLS.Slim.UnresolvedReferences {
			missing.formUnion(error.missing)
		}
		if !missing.isEmpty { throw MLS.Slim.UnresolvedReferences(missing: missing) }
		guard let signature, let signatureKey,
			try MLS.verifyWithLabel(
				provider, publicKey: signatureKey, label: "GroupInfoTBS",
				content: info.toBeSigned(), signature: signature.data)
		else { throw MLS.CryptoError.signatureVerificationFailed }
	}
}
