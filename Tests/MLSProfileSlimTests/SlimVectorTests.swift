import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSProfileSlim
import MLSTreeKEM
import MLSVectorSupport
import MLSVocabulary
import Testing

/// Test vectors for draft-robert-mls-slim-01 that this package emits, since
/// no official ones exist (`Vectors/slim-01/`). A record holds the inputs
/// and expected outputs an independent implementation needs, plus the
/// private keys a passive client joins with. Outputs that depend only on
/// their inputs are compared byte for byte. HPKE and AEAD outputs are
/// random, so those messages are checked by processing them.
///
/// Set `MLS_EMIT_SLIM_VECTORS` to a directory to write a fresh set there.
@Suite("draft-robert-mls-slim-01 emitted vectors")
struct SlimVectorTests {
	typealias Slim = MLS.Slim

	struct RefRecord: Codable {
		struct Entry: Codable {
			var label: String
			var object: HexData
			var ref: HexData
		}
		var cipherSuite: UInt16
		var refs: [Entry]

		enum CodingKeys: String, CodingKey {
			case cipherSuite = "cipher_suite"
			case refs
		}
	}

	struct KeyPackageBatchRecord: Codable {
		var cipherSuite: UInt16
		var keyPackages: [HexData]
		var keyPackageRefs: [HexData]
		var carrier: HexData
		var merkleRoot: HexData

		enum CodingKeys: String, CodingKey {
			case cipherSuite = "cipher_suite"
			case keyPackages = "key_packages"
			case keyPackageRefs = "key_package_refs"
			case carrier
			case merkleRoot = "merkle_root"
		}
	}

	struct TreeHashRecord: Codable {
		var cipherSuite: UInt16
		var ratchetTree: HexData
		var treeHash: HexData

		enum CodingKeys: String, CodingKey {
			case cipherSuite = "cipher_suite"
			case ratchetTree = "ratchet_tree"
			case treeHash = "tree_hash"
		}
	}

	/// A joiner's view: join from `welcome`, then apply each epoch's commit
	/// and open its application messages, matching `group_context` after
	/// each step.
	struct PassiveClientRecord: Codable {
		struct Application: Codable {
			var message: HexData
			var plaintext: HexData
		}
		struct Epoch: Codable {
			var commit: HexData
			var carrier: HexData
			var groupContext: HexData
			var applicationMessages: [Application]

			enum CodingKeys: String, CodingKey {
				case commit, carrier
				case groupContext = "group_context"
				case applicationMessages = "application_messages"
			}
		}
		var cipherSuite: UInt16
		var keyPackage: HexData
		var initPriv: HexData
		var encryptionPriv: HexData
		var welcome: HexData
		var welcomeCarrier: HexData
		var groupContext: HexData
		var epochs: [Epoch]

		enum CodingKeys: String, CodingKey {
			case cipherSuite = "cipher_suite"
			case keyPackage = "key_package"
			case initPriv = "init_priv"
			case encryptionPriv = "encryption_priv"
			case welcome
			case welcomeCarrier = "welcome_carrier"
			case groupContext = "group_context"
			case epochs
		}
	}

	struct Vectors {
		var refs: [RefRecord] = []
		var keyPackageBatch: [KeyPackageBatchRecord] = []
		var treeHashes: [TreeHashRecord] = []
		var passiveClient: [PassiveClientRecord] = []

		func files() throws -> [(name: String, json: Data)] {
			[
				("refs", try VectorFile.emit(refs)),
				("key-package-batch", try VectorFile.emit(keyPackageBatch)),
				("tree-hashes", try VectorFile.emit(treeHashes)),
				("passive-client", try VectorFile.emit(passiveClient)),
			]
		}
	}

	/// Two hash lengths, so no reference size is assumed.
	static let suites: [MLS.CipherSuite] = [.init(id: 0x0001), .init(id: 0x0005)]

	@Test("freshly emitted vectors survive JSON and verify")
	func emitThenConsume() throws {
		let emitted = try Self.generate()
		let files = try emitted.files()
		if let directory = ProcessInfo.processInfo.environment["MLS_EMIT_SLIM_VECTORS"] {
			let url = URL(fileURLWithPath: directory, isDirectory: true)
			try FileManager.default.createDirectory(
				at: url, withIntermediateDirectories: true)
			for file in files {
				try (file.json + Data("\n".utf8)).write(
					to: url.appendingPathComponent("\(file.name).json"))
			}
		}
		let decoder = JSONDecoder()
		let json = Dictionary(uniqueKeysWithValues: files.map { ($0.name, $0.json) })
		try Self.check(
			Vectors(
				refs: try decoder.decode(
					[RefRecord].self, from: try #require(json["refs"])),
				keyPackageBatch: try decoder.decode(
					[KeyPackageBatchRecord].self,
					from: try #require(json["key-package-batch"])),
				treeHashes: try decoder.decode(
					[TreeHashRecord].self,
					from: try #require(json["tree-hashes"])),
				passiveClient: try decoder.decode(
					[PassiveClientRecord].self,
					from: try #require(json["passive-client"]))))
	}

	@Test("the committed slim-01 vectors verify")
	func committedVectors() throws {
		let directory = "Vectors/slim-01"
		let vectors = Vectors(
			refs: try VectorFile.load("refs", subdirectory: directory),
			keyPackageBatch: try VectorFile.load(
				"key-package-batch", subdirectory: directory),
			treeHashes: try VectorFile.load("tree-hashes", subdirectory: directory),
			passiveClient: try VectorFile.load(
				"passive-client", subdirectory: directory))
		let suites = Self.suites.map(\.id)
		#expect(vectors.refs.map(\.cipherSuite) == suites)
		#expect(vectors.keyPackageBatch.map(\.cipherSuite) == suites)
		#expect(vectors.treeHashes.map(\.cipherSuite) == suites.flatMap { [$0, $0] })
		#expect(vectors.passiveClient.map(\.cipherSuite) == suites)
		#expect(vectors.keyPackageBatch.allSatisfy { $0.keyPackages.count == 3 })
		#expect(
			vectors.passiveClient.allSatisfy {
				$0.epochs.count == 2 && $0.epochs[1].applicationMessages.count == 1
			})
		try Self.check(vectors)
	}

	// MARK: - Emit

	static func generate() throws -> Vectors {
		var vectors = Vectors()
		for suite in suites {
			let alice = try Fixture.member(suite, identity: "alice")
			let bob = try Fixture.member(suite, identity: "bob")
			let charlie = try Fixture.member(suite, identity: "charlie")
			let joined = try Fixture.commit(
				try alice.create(groupID: Data("slim-01 vectors".utf8)), alice,
				proposals: [Fixture.add(bob)], carrier: bob.carrier)
			let add = try Fixture.commit(
				joined.after, alice, proposals: [Fixture.add(charlie)],
				carrier: charlie.carrier)
			let rotation = try Fixture.commit(add.after, alice, framing: .encrypted)
			var group = rotation.after
			let plaintext = Data("hello, bob".utf8)
			let application = try group.protect(
				alice.provider, applicationData: plaintext, sign: alice.sign)

			func epoch(
				_ sent: Fixture.Sent,
				_ applications: [PassiveClientRecord.Application] = []
			)
				throws -> PassiveClientRecord.Epoch
			{
				PassiveClientRecord.Epoch(
					commit: HexData(try sent.message.mlsEncoded()),
					carrier: HexData(try sent.carrier.mlsEncoded()),
					groupContext: HexData(try sent.after.context.mlsEncoded()),
					applicationMessages: applications)
			}
			vectors.passiveClient.append(
				PassiveClientRecord(
					cipherSuite: suite.id,
					keyPackage: HexData(try bob.keyPackage.mlsEncoded()),
					initPriv: secret(bob.initSecretKey),
					encryptionPriv: secret(bob.leafSecretKey),
					welcome: HexData(
						try Slim.Message.welcome(
							try Fixture.delivered(joined)
						).mlsEncoded()),
					welcomeCarrier: HexData(
						try Fixture.deliveredCarrier(joined).mlsEncoded()),
					groupContext: HexData(
						try joined.after.context.mlsEncoded()),
					epochs: [
						try epoch(add),
						try epoch(
							rotation,
							[
								.init(
									message: HexData(
										try Slim.Message
											.privateMessage(
												application
											)
											.mlsEncoded()
									),
									plaintext: HexData(
										plaintext))
							]),
					]))

			let provider = alice.provider
			func entry<Object: Slim.Referenceable>(_ object: Object) throws
				-> RefRecord.Entry
			{
				RefRecord.Entry(
					label: Object.referenceKind.label,
					object: HexData(try object.mlsEncoded()),
					ref: HexData(
						try Slim.Ref<Object>.compute(
							for: object, using: provider
						).value))
			}
			vectors.refs.append(
				RefRecord(
					cipherSuite: suite.id,
					refs: [
						try entry(
							try #require(
								bob.carrier.hpkePublicKeys.first)),
						try entry(
							try #require(
								bob.carrier.signaturePublicKeys
									.first)),
						try entry(
							try #require(bob.carrier.credentials.first)),
						try entry(
							try #require(
								add.carrier.hpkeCiphertexts.first)),
						try entry(
							try #require(bob.carrier.signatures.first)),
						try entry(bob.keyPackage),
					]))

			for sent in [add, rotation] {
				vectors.treeHashes.append(
					TreeHashRecord(
						cipherSuite: suite.id,
						ratchetTree: HexData(
							try Slim.encodeRatchetTree(
								sent.welcome.tree)),
						treeHash: HexData(sent.welcome.context.treeHash)))
			}

			vectors.keyPackageBatch.append(try keyPackageBatch(suite))
		}
		return vectors
	}

	static func keyPackageBatch(_ suite: MLS.CipherSuite) throws -> KeyPackageBatchRecord {
		let signer = try Fixture.Signer(suite, identity: "dave")
		let provider = signer.provider
		let entries = try (0..<3).map { _ in
			Slim.KeyPackage.BatchEntry(
				initKey: try provider.hpkeGenerateKeyPair().1,
				encryptionKey: try provider.hpkeGenerateKeyPair().1,
				lifetime: MLS.Lifetime(notBefore: 0, notAfter: .max),
				capabilities: Fixture.slimCapabilities(suite))
		}
		let batch = try Slim.KeyPackage.makeBatch(
			entries, signatureKey: signer.publicKey, credential: signer.credential,
			sign: signer.signingClosure, using: provider)
		let root = try Slim.KeyPackageMerkle.root(
			over: try batch.keyPackages.map {
				try $0.leafNode.toBeSigned(placement: .keyPackage).merkleLeafHash(
					using: provider)
			}, using: provider)
		return KeyPackageBatchRecord(
			cipherSuite: suite.id,
			keyPackages: try batch.keyPackages.map { HexData(try $0.mlsEncoded()) },
			keyPackageRefs: try batch.keyPackages.map {
				HexData(
					try Slim.KeyPackageRef.compute(for: $0, using: provider)
						.value)
			},
			carrier: HexData(try batch.carrier.mlsEncoded()), merkleRoot: HexData(root))
	}

	static func secret(_ key: MLS.HpkeSecretKey) -> HexData {
		HexData(key.data.withUnsafeBytes { Data($0) })
	}

	// MARK: - Consume

	static func check(_ vectors: Vectors) throws {
		for record in vectors.refs { try checkRefs(record) }
		for record in vectors.keyPackageBatch { try checkKeyPackageBatch(record) }
		for record in vectors.treeHashes { try checkTreeHash(record) }
		for record in vectors.passiveClient { try checkPassiveClient(record) }
	}

	static func checkRefs(_ record: RefRecord) throws {
		let provider = try Fixture.provider(.init(id: record.cipherSuite))
		func ref<Object: Slim.Referenceable>(_: Object.Type, _ entry: RefRecord.Entry)
			throws
			-> Data
		{
			try Slim.Ref<Object>.compute(
				for: try Object(mlsEncoded: entry.object.bytes), using: provider
			).value
		}
		#expect(
			Set(record.refs.map(\.label))
				== Set(Slim.ReferenceKind.allCases.map(\.label)))
		for entry in record.refs {
			let kind = try #require(
				Slim.ReferenceKind.allCases.first { $0.label == entry.label })
			let computed =
				switch kind {
				case .hpkePublicKey: try ref(MLS.HpkePublicKey.self, entry)
				case .signaturePublicKey:
					try ref(MLS.SignaturePublicKey.self, entry)
				case .credential: try ref(MLS.Credential.self, entry)
				case .hpkeCiphertext: try ref(MLS.HpkeCiphertext.self, entry)
				case .signature: try ref(Slim.Signature.self, entry)
				case .keyPackage: try ref(Slim.KeyPackage.self, entry)
				}
			#expect(computed == entry.ref.bytes, "\(entry.label)")
		}
	}

	/// Each package's ref, its OuterKeyPackageHash component, its Merkle
	/// proof against the batch root, and the batch signature over that root
	/// (-01 §4, §7.1, §7.2).
	static func checkKeyPackageBatch(_ record: KeyPackageBatchRecord) throws {
		let suite = MLS.CipherSuite(id: record.cipherSuite)
		let provider = try Fixture.provider(suite)
		let carrier = try Slim.LargeObjectCarrier(mlsEncoded: record.carrier.bytes)
		let packages = try record.keyPackages.map {
			try Slim.KeyPackage(mlsEncoded: $0.bytes)
		}
		#expect(
			try packages.map {
				try Slim.KeyPackageRef.compute(for: $0, using: provider).value
			}
				== record.keyPackageRefs.map(\.bytes))
		for package in packages {
			let leaf = package.leafNode
			let dictionary = try MLS.Extensions.AppDataDictionary(
				mlsEncoded: try #require(
					leaf.extensions.first {
						$0.type == Fixture.appDataDictionaryType
					}
				).data)
			#expect(
				dictionary.components[Slim.Draft01.ComponentID.outerKeyPackageHash]
					== (try Slim.OuterKeyPackageHash.compute(
						for: package.outerKeyPackage, using: provider
					).mlsEncoded()))

			let proof = try #require(leaf.proof)
			let leafHash = try leaf.toBeSigned(placement: .keyPackage).merkleLeafHash(
				using: provider)
			#expect(
				try Slim.KeyPackageMerkle.reconstructedRoot(
					from: proof, leafHash: leafHash, using: provider)
					== record.merkleRoot.bytes)

			let signatureKey = try #require(
				try carrier.signaturePublicKeys.first {
					try Slim.SignaturePublicKeyRef.compute(
						for: $0, using: provider)
						== leaf.signatureKeyRef
				})
			let signature = try #require(
				try carrier.signatures.first {
					try Slim.SignatureRef.compute(for: $0, using: provider)
						== leaf.signatureRef
				})
			let tbs = Slim.KeyPackageBatchTBS(
				version: package.outerKeyPackage.version,
				cipherSuite: package.outerKeyPackage.cipherSuite,
				signatureKeyRef: leaf.signatureKeyRef, treeSize: proof.treeSize,
				merkleRoot: record.merkleRoot.bytes)
			#expect(
				try MLS.verifyWithLabel(
					provider, publicKey: signatureKey,
					label: Slim.Draft01.SignatureLabel.keyPackageBatch,
					content: try tbs.mlsEncoded(), signature: signature.data))
		}
	}

	/// The tree hash over slim leaf and parent encodings (-01 §5).
	static func checkTreeHash(_ record: TreeHashRecord) throws {
		let provider = try Fixture.provider(.init(id: record.cipherSuite))
		let nodes = try Slim.decodeRatchetTree(record.ratchetTree.bytes).map {
			node -> MLS.TreeKEM.TreeNode<Slim.HPKEPublicKeyRef>? in
			switch node {
			case nil: return nil
			case .parent(let parent): return .parent(parent)
			case .leaf(let leaf):
				var parentHash: Data?
				if case .commit(let hash) = leaf.source { parentHash = hash }
				return .leaf(
					.init(
						encryptionKey: leaf.encryptionKeyRef,
						parentHash: parentHash,
						encoded: try leaf.mlsEncoded()))
			}
		}
		let tree = try MLS.TreeKEM.RatchetTree<Slim.HPKEPublicKeyRef>(nodes: nodes)
		#expect(try tree.treeHash(provider) == record.treeHash.bytes)
	}

	static func checkPassiveClient(_ record: PassiveClientRecord) throws {
		let provider = try Fixture.provider(.init(id: record.cipherSuite))
		func carrier(_ bytes: HexData) throws -> Slim.LargeObjectCarrier {
			try Slim.LargeObjectCarrier(mlsEncoded: bytes.bytes)
		}
		guard
			case .welcome(let welcome) = try Slim.Message(
				mlsEncoded: record.welcome.bytes)
		else { throw Fixture.Failure("not a Welcome") }
		var group = try Slim.Group.joining(
			provider, welcome: welcome, carrier: try carrier(record.welcomeCarrier),
			keyPackage: try Slim.KeyPackage(mlsEncoded: record.keyPackage.bytes),
			initSecretKey: try MLS.HpkeSecretKey(record.initPriv.bytes),
			leafSecretKey: try MLS.HpkeSecretKey(record.encryptionPriv.bytes))
		#expect(try group.context.mlsEncoded() == record.groupContext.bytes)

		for epoch in record.epochs {
			let transition = try group.validating(
				provider, commit: try Slim.Message(mlsEncoded: epoch.commit.bytes),
				carrier: try carrier(epoch.carrier), lifetimeCheck: .unchecked)
			let live = transition.group
			group = try Fixture.outcome(transition.takeOutput(), live).applied
			#expect(try group.context.mlsEncoded() == epoch.groupContext.bytes)
			for application in epoch.applicationMessages {
				guard
					case .privateMessage(let message) = try Slim.Message(
						mlsEncoded: application.message.bytes)
				else { throw Fixture.Failure("not a PrivateMessage") }
				let opened = try group.unprotect(provider, message: message)
				#expect(opened.applicationData == application.plaintext.bytes)
			}
		}
	}
}
