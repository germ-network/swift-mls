import Foundation
import MLSCodec
import MLSCrypto
import MLSKeySchedule
import MLSProfileSlim
import MLSVocabulary
import SecretBytes
import Testing

/// Tampered and malformed SlimWelcomes, mirroring the RFC 9420 profile's
/// hostile-Welcome suite where it applies. A tamper inside a GroupInfo
/// changes the HPKE context its entries are bound to, so each such test
/// re-signs the GroupInfo and re-seals bob's GroupSecrets: the join must
/// fail on the rule under test, not on the broken seal.
@Suite struct HostileWelcomeTests {
	typealias Slim = MLS.Slim

	private struct Scenario {
		let alice: Fixture.Member
		let bob: Fixture.Member
		let sent: Fixture.Sent
		var provider: any MLS.CipherSuiteProvider { alice.provider }

		init(_ presentation: Slim.WelcomePresentation = .plaintext(.keyPackageRef)) throws {
			alice = try Fixture.member()
			bob = try Fixture.member(identity: "bob")
			sent = try Fixture.commit(
				try alice.create(), alice, proposals: [Fixture.add(bob)],
				carrier: bob.carrier, presentation: presentation)
		}

		var welcome: Slim.Welcome { get throws { try Fixture.delivered(sent) } }

		var info: Slim.GroupInfo {
			get throws {
				try Fixture.groupInfo(
					of: welcome,
					welcomeSecret: sent.welcome.inputs.welcomeSecret,
					provider: provider)
			}
		}

		/// bob's GroupSecrets as the commit sealed them, with `psks`.
		func secrets(psks: [MLS.PreSharedKeyIdentifier] = []) throws -> MLS.GroupSecrets {
			MLS.GroupSecrets(
				joinerSecret: sent.welcome.inputs.joinerSecret,
				pathSecret: sent.welcome.inputs.pathSecrets[
					MLS.LeafIndex(value: 1)],
				psks: psks)
		}

		func sealed(_ payload: Data, context: Data) throws -> Slim.EncryptedGroupSecrets {
			let initKey = try #require(
				bob.carrier.hpkePublicKeys.first {
					(try? Slim.HPKEPublicKeyRef.compute(
						for: $0, using: provider))
						== bob.keyPackage.outerKeyPackage.initKeyRef
				})
			let (enc, ciphertext) = try MLS.encryptWithLabel(
				provider, publicKey: initKey, label: "Welcome", context: context,
				plaintext: payload)
			return Slim.EncryptedGroupSecrets(
				recipient: .keyPackageRef(
					try .compute(for: bob.keyPackage, using: provider)),
				encryptedGroupSecrets: MLS.HpkeCiphertext(
					kemOutput: enc, ciphertext: ciphertext))
		}

		/// A plaintext Welcome whose GroupInfo is edited, re-signed by
		/// `signer` and delivered with its new signature, and whose entry for
		/// bob carries `payload` sealed under the edited GroupInfo.
		func forged(
			edit: (inout Slim.GroupInfo) throws -> Void = { _ in },
			signer: Fixture.Member? = nil, payload: Data? = nil
		) throws -> (welcome: Slim.Welcome, carrier: Slim.LargeObjectCarrier) {
			var info = try info
			try edit(&info)
			let signature = Slim.Signature(
				try MLS.sign(
					(signer ?? alice).sign, role: .groupInfo,
					label: "GroupInfoTBS",
					content: try info.toBeSigned()))
			info.signature = .signatureRef(
				try .compute(for: signature, using: provider))
			var carrier = try Fixture.deliveredCarrier(sent)
			carrier.signatures.append(signature)
			let entry = try sealed(
				try payload ?? secrets().mlsEncoded(),
				context: try Fixture.encoded(info, in: .clear))
			return (
				Slim.Welcome(
					cipherSuite: try welcome.cipherSuite, secrets: [entry],
					groupInfo: .plaintext(info)), carrier
			)
		}

		func join(
			_ forged: (welcome: Slim.Welcome, carrier: Slim.LargeObjectCarrier),
			psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil }
		) throws -> Slim.Group {
			try Fixture.joinWelcome(
				bob, sent, welcome: forged.welcome, carrier: forged.carrier,
				psk: psk)
		}

		/// A GroupInfo's tree extension replaced by `nodes`.
		static func replacingTree(
			in info: inout Slim.GroupInfo, _ edit: (inout [Slim.Node?]) -> Void
		) throws {
			let index = try #require(
				info.extensions.firstIndex {
					$0.type == Slim.Draft01.ExtensionType.slimRatchetTree
				})
			var nodes = try Slim.decodeRatchetTree(info.extensions[index].data)
			edit(&nodes)
			info.extensions[index].data = try Slim.encodeRatchetTree(nodes)
		}
	}

	/// A GroupSecrets payload with a joiner secret of `joiner` and a path
	/// secret of `path`, either of which may be empty: `GroupSecrets` itself
	/// cannot hold an empty secret.
	private func payload(
		joiner: Data, path: Data?, psks: [MLS.PreSharedKeyIdentifier] = []
	) throws -> Data {
		var writer = MLS.Writer()
		try writer.writeOpaque(joiner)
		if let path {
			writer.writeUInt8(1)
			try writer.writeOpaque(path)
		} else {
			writer.writeUInt8(0)
		}
		try writer.encodeVector(psks)
		return writer.data
	}

	private func resumption(
		_ usage: MLS.ResumptionPSKUsage, _ nonce: UInt8
	) -> MLS.PreSharedKeyIdentifier {
		.resumption(
			.init(usage: usage, groupID: Data("group".utf8), epoch: 0),
			nonce: Data(repeating: nonce, count: 32))
	}

	@Test("an empty joiner secret is rejected")
	func emptyJoinerSecretRejected() throws {
		let scenario = try Scenario()
		let forged = try scenario.forged(
			payload: payload(joiner: Data(), path: Data(repeating: 1, count: 32)))
		#expect(throws: MLS.GroupError.emptyJoinerSecret) { try scenario.join(forged) }
	}

	@Test("an empty path secret is rejected")
	func emptyPathSecretRejected() throws {
		let scenario = try Scenario()
		let forged = try scenario.forged(
			payload: payload(joiner: Data(repeating: 1, count: 32), path: Data()))
		#expect(throws: MLS.GroupError.emptyPathSecret) { try scenario.join(forged) }
	}

	@Test("an unresolvable external PSK is rejected")
	func unresolvedPSKRejected() throws {
		let alice = try Fixture.member()
		let bob = try Fixture.member(identity: "bob")
		let identifier = MLS.PreSharedKeyIdentifier.external(
			pskID: Data("psk".utf8), nonce: Data(repeating: 7, count: 32))
		let secret = try SecretBytes(bytes: Data(repeating: 9, count: 32))
		let sent = try Fixture.commit(
			try alice.create(), alice,
			proposals: [Fixture.add(bob), .proposal(.preSharedKey(identifier))],
			carrier: bob.carrier, psk: { _ in secret })
		#expect(throws: MLS.GroupError.unresolvedPreSharedKey) {
			try Fixture.joinWelcome(bob, sent, psk: { _ in nil })
		}
	}

	@Test(
		"more than one reinit or branch resumption PSK is rejected as not sole")
	func multipleReinitBranchPSKsRejected() throws {
		let scenario = try Scenario()
		let ids = [resumption(.reinit, 1), resumption(.branch, 2)]
		let forged = try scenario.forged(payload: scenario.secrets(psks: ids).mlsEncoded())
		let secret = try SecretBytes(bytes: Data(repeating: 9, count: 32))
		#expect(throws: MLS.GroupError.resumptionPSKNotSole) {
			try scenario.join(forged, psk: { _ in secret })
		}
	}

	@Test("a lone reinit or branch PSK beside an allowed companion is an unsupported usage")
	func loneReinitIsUnsupportedUsage() throws {
		let scenario = try Scenario()
		let companion = MLS.PreSharedKeyIdentifier.external(
			pskID: Data("psk".utf8), nonce: Data(repeating: 7, count: 32))
		let secret = try SecretBytes(bytes: Data(repeating: 9, count: 32))
		for usage in [MLS.ResumptionPSKUsage.reinit, .branch] {
			let forged = try scenario.forged(
				payload: scenario.secrets(psks: [companion, resumption(usage, 1)])
					.mlsEncoded())
			#expect(throws: MLS.GroupError.unsupportedResumptionUsage) {
				try scenario.join(forged, psk: { _ in secret })
			}
		}
	}

	@Test("a Welcome for another cipher suite is rejected")
	func wrongCipherSuiteRejected() throws {
		let scenario = try Scenario()
		var welcome = try scenario.welcome
		welcome.cipherSuite = MLS.CipherSuite(id: 0x0007)
		#expect(throws: MLS.GroupError.cipherSuiteMismatch) {
			try Fixture.joinWelcome(scenario.bob, scenario.sent, welcome: welcome)
		}
		let forged = try scenario.forged {
			$0.groupContext.cipherSuite = MLS.CipherSuite(id: 0x0007)
		}
		#expect(throws: MLS.GroupError.cipherSuiteMismatch) { try scenario.join(forged) }
	}

	@Test("a Welcome with no entry for this joiner is rejected")
	func noMatchingEntryRejected() throws {
		let scenario = try Scenario()
		let carol = try Fixture.member(identity: "carol")
		var welcome = try scenario.welcome
		welcome.secrets[0].recipient = .keyPackageRef(
			try .compute(for: carol.keyPackage, using: scenario.provider))
		#expect(throws: MLS.GroupError.noMatchingWelcomeSecret) {
			try Fixture.joinWelcome(scenario.bob, scenario.sent, welcome: welcome)
		}
		welcome.secrets = []
		#expect(throws: MLS.GroupError.noMatchingWelcomeSecret) {
			try Fixture.joinWelcome(scenario.bob, scenario.sent, welcome: welcome)
		}
	}

	@Test("a tampered encrypted GroupInfo fails to open")
	func tamperedEncryptedGroupInfoRejected() throws {
		let scenario = try Scenario(.encrypted)
		guard case .encrypted(var sealed) = try scenario.welcome.groupInfo else {
			throw Fixture.Failure("expected an encrypted GroupInfo")
		}
		let original = sealed
		sealed[sealed.startIndex] ^= 1
		let welcome = Slim.Welcome(
			cipherSuite: try scenario.welcome.cipherSuite,
			secrets: [
				try scenario.sealed(
					scenario.secrets().mlsEncoded(), context: sealed)
			],
			groupInfo: .encrypted(sealed))
		do {
			_ = try Fixture.joinWelcome(scenario.bob, scenario.sent, welcome: welcome)
			Issue.record("the join opened a tampered GroupInfo")
		} catch MLS.CryptoError.aeadOpenFailed {
		}
		// The same re-seal around the untampered GroupInfo joins, so the
		// failure above is the GroupInfo's AEAD and not bob's entry.
		let intact = original
		let control = Slim.Welcome(
			cipherSuite: try scenario.welcome.cipherSuite,
			secrets: [
				try scenario.sealed(
					scenario.secrets().mlsEncoded(), context: intact)
			], groupInfo: .encrypted(intact))
		_ = try Fixture.joinWelcome(scenario.bob, scenario.sent, welcome: control)
	}

	@Test("trailing bytes after an encrypted GroupInfo are rejected")
	func trailingBytesAfterEncryptedGroupInfoRejected() throws {
		let scenario = try Scenario(.encrypted)
		let provider = scenario.provider
		var plaintext = try Fixture.encoded(try scenario.info, in: .encrypted)
		plaintext.append(0)
		let (key, nonce) = try MLS.KeySchedule.welcomeKeyNonce(
			provider, welcomeSecret: scenario.sent.welcome.inputs.welcomeSecret)
		let sealed = try provider.aeadSeal(
			key: key, nonce: nonce, aad: nil, plaintext: plaintext)
		let welcome = Slim.Welcome(
			cipherSuite: try scenario.welcome.cipherSuite,
			secrets: [
				try scenario.sealed(
					scenario.secrets().mlsEncoded(), context: sealed)
			],
			groupInfo: .encrypted(sealed))
		#expect(throws: MLS.CodecError.trailingBytes(1)) {
			try Fixture.joinWelcome(scenario.bob, scenario.sent, welcome: welcome)
		}
	}

	@Test("a GroupInfo with a bad signature is rejected")
	func badGroupInfoSignatureRejected() throws {
		let scenario = try Scenario()
		let forged = try scenario.forged(signer: scenario.bob)
		do {
			_ = try scenario.join(forged)
			Issue.record("the join accepted a GroupInfo signed by another member")
		} catch MLS.CryptoError.signatureVerificationFailed {
		}
	}

	@Test("no consumer hook runs before the GroupInfo signature is verified")
	func signatureVerifiedBeforeHooks() throws {
		let scenario = try Scenario()
		let forged = try scenario.forged(signer: scenario.bob)
		let bob = scenario.bob
		let ran = Locked<[String]>([])
		do {
			_ = try Slim.Group.joining(
				bob.provider, welcome: forged.welcome, carrier: forged.carrier,
				keyPackage: bob.keyPackage, initSecretKey: bob.initSecretKey,
				leafSecretKey: bob.leafSecretKey, psk: { _ in nil },
				recipientDecryptor: nil,
				leafAuthentication: .init { _, _, _ in
					ran.withLock { $0.append("leaf") }
				},
				classifier: .opaque,
				postJoinCheck: { _, _ in ran.withLock { $0.append("join") } },
				postCommitCheck: nil)
			Issue.record("the join accepted a GroupInfo signed by another member")
		} catch MLS.CryptoError.signatureVerificationFailed {
		}
		#expect(ran.withLock { $0 }.isEmpty)
	}

	@Test("an encrypted GroupInfo carrying a signature_ref is rejected on join")
	func encryptedGroupInfoWithSignatureRefRejected() throws {
		let scenario = try Scenario(.plaintext(.keyPackageRef))
		var info = try scenario.info
		let signature = Slim.Signature(Data(repeating: 1, count: 64))
		info.signature = .signatureRef(
			try .compute(for: signature, using: scenario.provider))
		var clear = MLS.Writer()
		try info.encode(in: .clear, to: &clear)
		let (key, nonce) = try MLS.KeySchedule.welcomeKeyNonce(
			scenario.provider, welcomeSecret: scenario.sent.welcome.inputs.welcomeSecret
		)
		let sealed = try scenario.provider.aeadSeal(
			key: key, nonce: nonce, aad: nil, plaintext: clear.data)
		let welcome = Slim.Welcome(
			cipherSuite: try scenario.welcome.cipherSuite,
			secrets: [
				try scenario.sealed(
					scenario.secrets().mlsEncoded(), context: sealed)
			],
			groupInfo: .encrypted(sealed))
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signature)) {
			try Fixture.joinWelcome(scenario.bob, scenario.sent, welcome: welcome)
		}

		var inline = try scenario.info
		inline.signature = .signature(signature)
		let plaintext = Slim.Welcome(
			cipherSuite: try scenario.welcome.cipherSuite,
			secrets: try scenario.welcome.secrets,
			groupInfo: .plaintext(inline))
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signatureRef)) {
			try Fixture.joinWelcome(scenario.bob, scenario.sent, welcome: plaintext)
		}
	}

	@Test("a blank signer leaf is rejected as blankSignerLeaf")
	func blankSignerRejected() throws {
		let scenario = try Scenario()
		let forged = try scenario.forged {
			try Scenario.replacingTree(in: &$0) { $0[0] = nil }
		}
		#expect(throws: MLS.GroupError.blankSignerLeaf) { try scenario.join(forged) }
	}

	@Test("a GroupInfo without slim_ratchet_tree is rejected")
	func missingRatchetTreeRejected() throws {
		let scenario = try Scenario()
		let forged = try scenario.forged { $0.extensions = [] }
		#expect(throws: MLS.GroupError.missingRatchetTree) { try scenario.join(forged) }
	}

	@Test("a leaf_node_index entry naming another member's leaf finds no secret")
	func leafIndexForAnotherLeafRejected() throws {
		let scenario = try Scenario(.plaintext(.leafNodeIndex))
		var welcome = try scenario.welcome
		welcome.secrets[0].recipient = .leafNodeIndex(MLS.LeafIndex(value: 0))
		#expect(throws: MLS.GroupError.noMatchingWelcomeSecret) {
			try Fixture.joinWelcome(scenario.bob, scenario.sent, welcome: welcome)
		}
	}

	@Test("a wrong confirmation tag is rejected")
	func confirmationTagMismatchRejected() throws {
		let scenario = try Scenario()
		let forged = try scenario.forged {
			$0.confirmationTag = MLS.ConfirmationTag(Data(repeating: 1, count: 32))
		}
		#expect(throws: MLS.GroupError.confirmationTagMismatch) {
			try scenario.join(forged)
		}
	}

	@Test("a GroupInfo for another protocol version is rejected")
	func wrongProtocolVersionRejected() throws {
		let scenario = try Scenario()
		let forged = try scenario.forged {
			$0.groupContext.version = MLS.ProtocolVersion(id: 2)
		}
		#expect(throws: MLS.GroupError.protocolVersionMismatch) {
			try scenario.join(forged)
		}
	}

	@Test(
		"a signer past the end of the tree or at a parent node is rejected as blankSignerLeaf"
	)
	func outOfRangeSignerRejected() throws {
		let scenario = try Scenario()
		let past = try scenario.forged { $0.signer = MLS.LeafIndex(value: 9) }
		#expect(throws: MLS.GroupError.blankSignerLeaf) { try scenario.join(past) }
		let parent = try scenario.forged {
			try Scenario.replacingTree(in: &$0) { nodes in
				nodes[0] = nodes[1]
			}
		}
		#expect(throws: MLS.GroupError.blankSignerLeaf) { try scenario.join(parent) }
	}

	@Test("a tree without the joiner's leaf is rejected as ownLeafNotFound")
	func ownLeafMissingRejected() throws {
		let scenario = try Scenario()
		let forged = try scenario.forged {
			try Scenario.replacingTree(in: &$0) { $0[2] = nil }
		}
		#expect(throws: MLS.GroupError.ownLeafNotFound) { try scenario.join(forged) }
	}

	@Test("a lone reinit PSK is refused as unsupported before it is resolved")
	func loneReinitRefusedBeforeResolution() throws {
		let scenario = try Scenario()
		let forged = try scenario.forged(
			payload: scenario.secrets(psks: [resumption(.reinit, 1)]).mlsEncoded())
		#expect(throws: MLS.GroupError.unsupportedResumptionUsage) {
			try scenario.join(forged, psk: { _ in nil })
		}
		_ = try scenario.join(scenario.forged())
	}

	@Test("an epoch at the join limit is rejected")
	func epochLimitRejected() throws {
		let scenario = try Scenario()
		let limit = MLS.GroupContext.joinEpochLimit
		let forged = try scenario.forged { $0.groupContext.epoch = limit }
		#expect(throws: MLS.GroupError.epochOutOfRange(limit)) { try scenario.join(forged) }
	}
}
