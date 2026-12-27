import Foundation
import MLSCodec
import MLSCrypto
import MLSKeySchedule
import MLSVocabulary
import SecretBytes

extension MLS.Slim {
	/// How a commit presents its Welcome's GroupInfo and names its recipients
	/// (-01 §8.1–§8.3). A `leaf_node_index` recipient exists only beside a
	/// GroupInfo in the clear (-01 §8.2), so the encrypted form has none.
	public enum WelcomePresentation: Sendable, Hashable {
		/// How each new member's `SlimEncryptedGroupSecrets` names it.
		public enum RecipientIdentifier: Sendable, Hashable {
			/// `slim_key_package_ref`, encrypted to the KeyPackage's init key.
			case keyPackageRef
			/// `leaf_node_index`, encrypted to the new leaf's HPKE encryption
			/// key: this package's reading, not the draft's (-01 §8.2 names
			/// no key).
			case leafNodeIndex
		}

		/// `WelcomeGroupInfo.encrypted`: sealed under the welcome key, with
		/// an inline signature; recipients by KeyPackageRef.
		case encrypted
		/// `WelcomeGroupInfo.plaintext`: a `signature_ref` GroupInfo whose
		/// signature goes in ``SentWelcome/carrier``.
		case plaintext(RecipientIdentifier)
		/// `group_info` absent, for the DS to populate with
		/// ``SentWelcome/groupInfo`` before delivery (-01 §8.1).
		case omitted(RecipientIdentifier)
	}

	/// The Welcome a commit emits for the members it adds.
	public struct SentWelcome: Sendable, Equatable {
		/// The Welcome to deliver; for ``WelcomePresentation/omitted(_:)``,
		/// `group_info` is absent until the DS fills it in.
		public let message: Welcome
		/// The GroupInfo the DS must place in `message` as a plaintext
		/// `WelcomeGroupInfo`, byte-for-byte (-01 §8.1). Present only for
		/// ``WelcomePresentation/omitted(_:)``.
		public let groupInfo: GroupInfo?
		/// The GroupInfo's signature for ``WelcomePresentation/plaintext(_:)``
		/// and ``WelcomePresentation/omitted(_:)``; empty for
		/// ``WelcomePresentation/encrypted``. The DS also
		/// supplies the new tree's objects: ``Group/treeObjects()`` of the
		/// committer's group once the commit applies.
		public let carrier: LargeObjectCarrier
	}
}

extension MLS.Slim.WelcomePresentation {
	var recipientIdentifier: RecipientIdentifier {
		switch self {
		case .encrypted: .keyPackageRef
		case .plaintext(let identifier), .omitted(let identifier): identifier
		}
	}
}

extension MLS.Slim.Group {
	/// Each Add's KeyPackage with the HPKE key its Welcome entry is encrypted
	/// to, in proposal order. Throws ``MLS/Slim/UnresolvedReferences`` naming
	/// every such key not yet supplied.
	static func welcomeRecipients(
		of proposals: [MLS.Slim.ResolvedProposal],
		for presentation: MLS.Slim.WelcomePresentation
	) throws -> [(keyPackage: MLS.Slim.KeyPackage, key: MLS.HpkePublicKey)] {
		var recipients: [(keyPackage: MLS.Slim.KeyPackage, key: MLS.HpkePublicKey)] = []
		var missing: Set<MLS.Slim.ReferenceID> = []
		for proposal in proposals {
			let added: MLS.Slim.ResolvedKeyPackage
			switch proposal {
			case .add(let keyPackage), .customAdd(_, let keyPackage): added = keyPackage
			default: continue
			}
			let (key, ref) =
				switch presentation.recipientIdentifier {
				case .keyPackageRef:
					(added.initKey, added.keyPackage.outerKeyPackage.initKeyRef)
				case .leafNodeIndex:
					(
						added.leaf.encryptionKey,
						added.leaf.leafNode.encryptionKeyRef
					)
				}
			if let key {
				recipients.append((added.keyPackage, key))
			} else {
				missing.insert(MLS.Slim.ReferenceID(ref))
			}
		}
		if !missing.isEmpty { throw MLS.Slim.UnresolvedReferences(missing: missing) }
		return recipients
	}
}

extension MLS.Slim.PendingCommit {
	/// The Welcome for the members this commit added, nil when it added none.
	/// The GroupInfo is signed by `committer` and checked against its leaf in
	/// the new tree, which is the key a joiner verifies with: a `sign` that
	/// answers `.groupInfo` with another key fails here, not at the joiner.
	func welcome(
		for recipients: [(keyPackage: MLS.Slim.KeyPackage, key: MLS.HpkePublicKey)],
		pskIDs: [MLS.PreSharedKeyIdentifier],
		presentation: MLS.Slim.WelcomePresentation,
		committer: MLS.LeafIndex,
		sign: MLS.SigningClosure, _ provider: any MLS.CipherSuiteProvider
	) throws -> MLS.Slim.SentWelcome? {
		typealias Slim = MLS.Slim
		guard let inputs = welcomeInputs, !inputs.addedLeaves.isEmpty else { return nil }
		guard let signatureKey = delta.newMemberViews[committer]?.signatureKey else {
			throw MLS.GroupError.ownLeafNotFound
		}
		var info = Slim.GroupInfo(
			groupContext: newContext,
			extensions: [
				MLS.Extension(
					type: Slim.Draft01.ExtensionType.slimRatchetTree,
					data: try Slim.encodeRatchetTree(newTreeNodes()))
			], confirmationTag: confirmationTag, signer: committer,
			signature: .signature(Slim.Signature(Data())))
		let tbs = try info.toBeSigned()
		let signature = Slim.Signature(
			try MLS.sign(sign, role: .groupInfo, label: "GroupInfoTBS", content: tbs))
		guard
			try MLS.verifyWithLabel(
				provider, publicKey: signatureKey, label: "GroupInfoTBS",
				content: tbs, signature: signature.data)
		else { throw MLS.CryptoError.signatureVerificationFailed }

		var carrier = Slim.LargeObjectCarrier()
		let welcomeInfo: Slim.WelcomeGroupInfo?
		let context: Data
		switch presentation {
		case .encrypted:
			info.signature = .signature(signature)
			let (key, nonce) = try MLS.KeySchedule.welcomeKeyNonce(
				provider, welcomeSecret: inputs.welcomeSecret)
			var writer = MLS.Writer()
			try info.encode(in: .encrypted, to: &writer)
			context = try provider.aeadSeal(
				key: key, nonce: nonce, aad: nil, plaintext: writer.data)
			welcomeInfo = .encrypted(context)
		case .plaintext, .omitted:
			info.signature = .signatureRef(
				try .compute(for: signature, using: provider))
			carrier.signatures = [signature]
			var writer = MLS.Writer()
			try info.encode(in: .clear, to: &writer)
			context = writer.data
			if case .plaintext = presentation {
				welcomeInfo = .plaintext(info)
			} else {
				welcomeInfo = nil
			}
		}

		var secrets: [Slim.EncryptedGroupSecrets] = []
		for (keyPackage, key) in recipients {
			let record = try keyPackage.leafNode.mlsEncoded()
			guard
				let leaf = inputs.addedLeaves.first(where: {
					newTree.leaf(at: $0)?.encoded == record
				})
			else { throw MLS.GroupError.welcomeCoverageIncomplete }
			let groupSecrets = MLS.GroupSecrets(
				joinerSecret: inputs.joinerSecret,
				pathSecret: inputs.pathSecrets[leaf],
				psks: pskIDs)
			let (enc, ciphertext) = try MLS.encryptWithLabel(
				provider, publicKey: key, label: "Welcome", context: context,
				plaintext: try groupSecrets.mlsEncoded())
			let recipient: Slim.Recipient =
				switch presentation.recipientIdentifier {
				case .keyPackageRef:
					.keyPackageRef(
						try .compute(for: keyPackage, using: provider))
				case .leafNodeIndex: .leafNodeIndex(leaf)
				}
			secrets.append(
				Slim.EncryptedGroupSecrets(
					recipient: recipient,
					encryptedGroupSecrets: MLS.HpkeCiphertext(
						kemOutput: enc, ciphertext: ciphertext)))
		}
		var omitted: Slim.GroupInfo?
		if case .omitted = presentation { omitted = info }
		return Slim.SentWelcome(
			message: Slim.Welcome(
				cipherSuite: provider.cipherSuite, secrets: secrets,
				groupInfo: welcomeInfo),
			groupInfo: omitted, carrier: carrier)
	}
}
