import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSGroupEngine
import MLSProfileSlim
import MLSTreeMath
import MLSVocabulary
import Testing

/// SlimKeyPackage processing: RFC 9420 §10.1 with -01 §7.3's exceptions, one rejection per rule.
@Suite struct KeyPackageValidationTests {
	typealias Slim = MLS.Slim
	static let suiteOne = MLS.CipherSuite(id: 0x0001)
	static let outerHashID = Slim.Draft01.ComponentID.outerKeyPackageHash.rawValue
	static let x509 = MLS.CredentialType(.x509)

	// MARK: Helpers

	private static func group(
		_ suite: MLS.CipherSuite = suiteOne, version: MLS.ProtocolVersion = .mls10
	) -> MLS.GroupContext {
		MLS.GroupContext(
			version: version, cipherSuite: suite, groupID: Data([0x01]), epoch: 1,
			treeHash: Data(), confirmedTranscriptHash: Data(), extensions: [])
	}

	private static func roster(
		_ suite: MLS.CipherSuite = suiteOne,
		requirements: MLS.RequiredCapabilities? = nil,
		credentialTypes: Set<MLS.CredentialType> = [.init(.basic)]
	) -> MLS.GroupEngine.LeafPolicyRoster {
		MLS.GroupEngine.LeafPolicyRoster(
			groupRequirements: requirements, memberCredentialTypes: credentialTypes,
			memberCapabilities: [Fixture.capabilities(suite)])
	}

	private static func validate(
		_ resolved: Slim.ResolvedKeyPackage, signer: Fixture.Signer,
		group: MLS.GroupContext? = nil, roster: MLS.GroupEngine.LeafPolicyRoster? = nil,
		currentTime: UInt64? = nil
	) throws {
		try resolved.validate(
			groupContext: group ?? Self.group(signer.suite),
			roster: roster ?? Self.roster(signer.suite), currentTime: currentTime,
			using: signer.provider)
	}

	/// A one-package batch whose leaf extensions are `leafExtensions`.
	private static func batch(
		_ signer: Fixture.Signer, edit: (inout Fixture.BatchEntry) -> Void = { _ in }
	) throws -> Fixture.HandBatch {
		var entry = try Fixture.entry(signer)
		edit(&entry)
		return try Fixture.handBatch(signer, entries: [entry])
	}

	private static func batch(
		_ signer: Fixture.Signer,
		leafExtensions: @escaping Fixture.LeafExtensions
	) throws -> Fixture.HandBatch {
		try batch(signer) { $0.leafExtensions = leafExtensions }
	}

	private static func dictionary(
		_ entries:
			@escaping (Slim.OuterKeyPackage, any MLS.CipherSuiteProvider) throws ->
			[(id: UInt16, data: Data)]
	) -> Fixture.LeafExtensions {
		{ outer, provider in [try Fixture.appDataExtension(try entries(outer, provider))] }
	}

	/// `error` when the package resolves from `resolver`.
	private static func expect<E: Error & Equatable>(
		_ error: E, resolving keyPackage: Slim.KeyPackage,
		from resolver: Slim.LargeObjectResolver = Slim.LargeObjectResolver(),
		using provider: any MLS.CipherSuiteProvider,
		sourceLocation: SourceLocation = #_sourceLocation
	) {
		#expect(throws: error, sourceLocation: sourceLocation) {
			try Slim.ResolvedKeyPackage(
				resolving: keyPackage, from: resolver, using: provider)
		}
	}

	// MARK: Valid and §7.2 outer hash

	@Test("A batch package validates with no outer or per-package leaf signature")
	func validPackageValidatesWithoutOuterOrLeafSignature() throws {
		for suite in Fixture.suites {
			let signer = try Fixture.Signer(suite)
			let batch = try Fixture.handBatch(signer, count: 3)
			for index in batch.keyPackages.indices {
				try Self.validate(try batch.resolved(at: index), signer: signer)
			}
		}
	}

	@Test("A leaf without app_data_dictionary is rejected")
	func missingAppDataDictionaryIsRejected() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let none = try Self.batch(signer) { $0.leafExtensions = { _, _ in [] } }
		Self.expect(
			Slim.KeyPackageError.missingOuterKeyPackageHash,
			resolving: none.keyPackages[0],
			from: try none.resolver(), using: signer.provider)
		// An extension of another type is not a dictionary.
		let other = try Self.batch(signer) {
			$0.leafExtensions = { _, _ in
				[MLS.Extension(type: .init(rawValue: 0x7F01), data: Data([1]))]
			}
			$0.capabilities = Fixture.capabilities(
				signer.suite, extensions: [.init(rawValue: 0x7F01)])
		}
		Self.expect(
			Slim.KeyPackageError.missingOuterKeyPackageHash,
			resolving: other.keyPackages[0],
			from: try other.resolver(), using: signer.provider)
	}

	@Test("An app_data_dictionary without the outer hash component is rejected")
	func missingOuterHashComponentIsRejected() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		for entries in [[], [(id: UInt16(0x9000), data: Data([1]))]] {
			let batch = try Self.batch(
				signer, leafExtensions: Self.dictionary { _, _ in entries })
			Self.expect(
				Slim.KeyPackageError.missingOuterKeyPackageHash,
				resolving: batch.keyPackages[0], from: try batch.resolver(),
				using: signer.provider)
		}
	}

	@Test("A malformed outer hash component is rejected")
	func malformedOuterHashIsRejected() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let provider = signer.provider
		func check(_ leafExtensions: @escaping Fixture.LeafExtensions) throws {
			let batch = try Self.batch(signer, leafExtensions: leafExtensions)
			Self.expect(
				Slim.KeyPackageError.malformedOuterKeyPackageHash,
				resolving: batch.keyPackages[0], from: try batch.resolver(),
				using: provider)
		}
		// A length prefix that runs past the value.
		try check(Self.dictionary { _, _ in [(Self.outerHashID, Data([0x05, 0x01]))] })
		// A valid hash followed by a stray byte.
		try check(
			Self.dictionary { outer, provider in
				let hash = try Fixture.outerHashEntry(for: outer, using: provider)
				return [(hash.id, hash.data + Data([0x00]))]
			})
		// A dictionary that does not decode at all.
		try check { _, _ in
			[
				MLS.Extension(
					type: Fixture.appDataDictionaryType,
					data: Data([0x05, 0x01]))
			]
		}
	}

	@Test("A duplicated outer hash component is rejected")
	func duplicateOuterHashIsRejected() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let batch = try Self.batch(
			signer,
			leafExtensions: Self.dictionary { outer, provider in
				let hash = try Fixture.outerHashEntry(for: outer, using: provider)
				return [hash, hash]
			})
		Self.expect(
			Slim.KeyPackageError.duplicateOuterKeyPackageHash,
			resolving: batch.keyPackages[0],
			from: try batch.resolver(), using: signer.provider)
	}

	@Test("An outer hash that does not match the outer package is rejected")
	func outerHashMismatchIsRejected() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let provider = signer.provider
		let wrong = try Slim.OuterKeyPackageHash(
			Data(repeating: 0x5A, count: provider.hashSize)
		).mlsEncoded()
		let batch = try Self.batch(
			signer,
			leafExtensions: Self.dictionary { _, _ in [(Self.outerHashID, wrong)] })
		Self.expect(
			Slim.KeyPackageError.outerKeyPackageHashMismatch,
			resolving: batch.keyPackages[0],
			from: try batch.resolver(), using: provider)

		// Another package's hash, in a batch of two, is not this package's.
		let other = try Fixture.handBatch(signer)
		let otherHash = try Slim.OuterKeyPackageHash.compute(
			for: other.keyPackages[0].outerKeyPackage, using: provider
		).mlsEncoded()
		let swapped = try Self.batch(
			signer,
			leafExtensions: Self.dictionary { _, _ in [(Self.outerHashID, otherHash)] })
		Self.expect(
			Slim.KeyPackageError.outerKeyPackageHashMismatch,
			resolving: swapped.keyPackages[0],
			from: try swapped.resolver(), using: provider)
	}

	@Test("Changing the init key reference or the outer extensions alone breaks the outer hash")
	func outerHashCoversEveryOuterField() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let provider = signer.provider
		let batch = try Fixture.handBatch(signer)
		let valid = batch.keyPackages[0]
		_ = try batch.resolved()

		var initKey = valid
		initKey.outerKeyPackage.initKeyRef = try .compute(
			for: signer.hpkePublicKey(), using: provider)
		Self.expect(
			Slim.KeyPackageError.outerKeyPackageHashMismatch, resolving: initKey,
			from: try batch.resolver(), using: provider)

		var extensions = valid
		extensions.outerKeyPackage.extensions = [
			MLS.Extension(type: .init(rawValue: 0x7F01), data: Data([1]))
		]
		Self.expect(
			Slim.KeyPackageError.outerKeyPackageHashMismatch, resolving: extensions,
			from: try batch.resolver(), using: provider)
	}

	@Test("Outer hash components in two app_data_dictionary extensions are rejected")
	func twoAppDataDictionariesAreRejected() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let provider = signer.provider
		var package = try Fixture.handBatch(signer).keyPackages[0]
		let leaf = package.leafNode
		let hash = try Fixture.outerHashEntry(for: package.outerKeyPackage, using: provider)
		// Only in memory: a list of extensions with a repeated type neither
		// encodes nor decodes.
		let twice = try Slim.LeafNodeTBS(
			encryptionKeyRef: leaf.encryptionKeyRef,
			signatureKeyRef: leaf.signatureKeyRef,
			credentialRef: leaf.credentialRef, capabilities: leaf.capabilities,
			source: leaf.source,
			extensions: [
				try Fixture.appDataExtension([hash]),
				try Fixture.appDataExtension([hash]),
			],
			placement: .keyPackage)
		package.leafNode = try Slim.LeafNode(
			tbs: twice, signatureRef: leaf.signatureRef, proof: leaf.proof)
		#expect(throws: (any Error).self) { try package.leafNode.mlsEncoded() }
		do {
			_ = try Slim.ResolvedKeyPackage(
				resolving: package, from: Slim.LargeObjectResolver(),
				using: provider)
			Issue.record("a leaf with two dictionaries resolved")
		} catch let error as MLS.WireError {
			let raw = MLS.Extensions.AppDataDictionary.extensionType
			let type = MLS.ExtensionType(rawValue: raw)
			#expect(error == .duplicateExtensionType(type))
		}
	}

	@Test("An app_data_dictionary repeating some other component is malformed")
	func otherRepeatedComponentIsMalformed() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		for repeated in [
			[
				(id: UInt16(0x9000), data: Data([1])),
				(id: UInt16(0x9000), data: Data([2])),
			],
			// Not in ascending component order.
			[
				(id: UInt16(0x9000), data: Data([1])),
				(id: UInt16(0x8FFF), data: Data([2])),
			],
		] {
			let batch = try Self.batch(
				signer,
				leafExtensions: Self.dictionary { outer, provider in
					[try Fixture.outerHashEntry(for: outer, using: provider)]
						+ repeated
				})
			Self.expect(
				Slim.KeyPackageError.malformedOuterKeyPackageHash,
				resolving: batch.keyPackages[0], from: try batch.resolver(),
				using: signer.provider)
		}
	}

	// MARK: Face checks

	/// Every rule resolution checks before it resolves anything.
	enum FaceFailure: CaseIterable {
		case version, cipherSuite, updateSource, commitSource, initKeyReused
		case missingOuterHash, malformedOuterHash, duplicateOuterHash, outerHashMismatch
		case emptyBatchProof, leafIndexOutOfRange, proofTooShort, leftoverProofEntries
	}

	private static func faceFailingPackage(
		_ failure: FaceFailure, signer: Fixture.Signer
	) throws -> Slim.KeyPackage {
		let provider = signer.provider
		let group = Data([0x01])
		let placement = Slim.LeafNode.Placement.inGroup(
			groupID: group, leafIndex: MLS.LeafIndex(value: 0))
		func replacingProof(
			_ edit: (inout Slim.KeyPackageMerkleProof) -> Void
		) throws -> Slim.KeyPackage {
			var package = try Fixture.handBatch(signer, count: 3).keyPackages[0]
			var proof = try #require(package.leafNode.proof)
			edit(&proof)
			package.leafNode = try package.leafNode.replacing(proof: .some(proof))
			return package
		}
		func replacingSource(_ source: MLS.LeafNodeSource) throws -> Slim.KeyPackage {
			var package = try Fixture.handBatch(signer).keyPackages[0]
			package.leafNode = try Fixture.signedLeaf(
				signer, source: source, placement: placement
			).leaf
			return package
		}
		func extensions(
			_ entries:
				@escaping (Slim.OuterKeyPackage, any MLS.CipherSuiteProvider) throws
				->
				[MLS.Extension]
		) throws -> Slim.KeyPackage {
			try Self.batch(signer, leafExtensions: entries).keyPackages[0]
		}
		switch failure {
		case .version:
			return try Fixture.handBatch(signer, version: .init(id: 2)).keyPackages[0]
		case .cipherSuite:
			return try Fixture.handBatch(signer, cipherSuite: .init(id: 0x0003))
				.keyPackages[0]
		case .updateSource: return try replacingSource(.update)
		case .commitSource: return try replacingSource(.commit(parentHash: Data([0x0F])))
		case .initKeyReused:
			var package = try Fixture.handBatch(signer).keyPackages[0]
			package.outerKeyPackage.initKeyRef = package.leafNode.encryptionKeyRef
			return package
		case .missingOuterHash: return try extensions { _, _ in [] }
		case .malformedOuterHash:
			return try extensions { _, _ in
				[
					try Fixture.appDataExtension([
						(Self.outerHashID, Data([0x05, 0x01]))
					])
				]
			}
		case .duplicateOuterHash:
			return try extensions { outer, provider in
				let hash = try Fixture.outerHashEntry(for: outer, using: provider)
				return [try Fixture.appDataExtension([hash, hash])]
			}
		case .outerHashMismatch:
			return try extensions { _, _ in
				let wrong = try Slim.OuterKeyPackageHash(
					Data(repeating: 1, count: provider.hashSize)
				).mlsEncoded()
				return [try Fixture.appDataExtension([(Self.outerHashID, wrong)])]
			}
		case .emptyBatchProof: return try replacingProof { $0.treeSize = 0 }
		case .leafIndexOutOfRange: return try replacingProof { $0.leafIndex = $0.treeSize }
		case .proofTooShort: return try replacingProof { _ = $0.path.removeLast() }
		case .leftoverProofEntries:
			return try replacingProof {
				$0.path.append(Data(repeating: 0, count: provider.hashSize))
			}
		}
	}

	@Test(
		"A package invalid on its face throws its exact error with no object supplied",
		arguments: FaceFailure.allCases)
	func structureIsCheckedBeforeResolution(_ failure: FaceFailure) throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let provider = signer.provider
		let package = try Self.faceFailingPackage(failure, signer: signer)
		switch failure {
		case .version:
			Self.expect(
				MLS.GroupError.protocolVersionMismatch, resolving: package,
				using: provider)
		case .cipherSuite:
			Self.expect(
				MLS.GroupError.cipherSuiteMismatch, resolving: package,
				using: provider)
		case .updateSource, .commitSource:
			Self.expect(
				MLS.GroupError.wrongLeafNodeSource, resolving: package,
				using: provider)
		case .initKeyReused:
			Self.expect(
				MLS.GroupError.keyPackageInitKeyReused, resolving: package,
				using: provider)
		case .missingOuterHash:
			Self.expect(
				Slim.KeyPackageError.missingOuterKeyPackageHash, resolving: package,
				using: provider)
		case .malformedOuterHash:
			Self.expect(
				Slim.KeyPackageError.malformedOuterKeyPackageHash,
				resolving: package, using: provider)
		case .duplicateOuterHash:
			Self.expect(
				Slim.KeyPackageError.duplicateOuterKeyPackageHash,
				resolving: package, using: provider)
		case .outerHashMismatch:
			Self.expect(
				Slim.KeyPackageError.outerKeyPackageHashMismatch,
				resolving: package, using: provider)
		case .emptyBatchProof, .leafIndexOutOfRange, .proofTooShort, .leftoverProofEntries:
			Self.expect(
				Slim.KeyPackageError.invalidMerkleProof, resolving: package,
				using: provider)
		}
	}

	@Test("A wrong-length reference is reported as invalid even when other objects are missing")
	func invalidReferenceOutranksMissingObject() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let provider = signer.provider
		var package = try Fixture.handBatch(signer).keyPackages[0]
		let leaf = package.leafNode
		let tbs = try Slim.LeafNodeTBS(
			encryptionKeyRef: leaf.encryptionKeyRef,
			signatureKeyRef: leaf.signatureKeyRef,
			credentialRef: Slim.CredentialRef(Data([1, 2, 3])),
			capabilities: leaf.capabilities, source: leaf.source,
			extensions: leaf.extensions, placement: .keyPackage)
		package.leafNode = try Slim.LeafNode(
			tbs: tbs, signatureRef: leaf.signatureRef, proof: leaf.proof)
		Self.expect(
			Slim.InvalidReference.lengthMismatch(
				expected: provider.hashSize, actual: 3),
			resolving: package, using: provider)
	}

	@Test("A KeyPackage decoded with an update leaf is rejected")
	func updateLeafInKeyPackageIsRejected() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let package = try Self.faceFailingPackage(.updateSource, signer: signer)
		let decoded = try Slim.KeyPackage(mlsEncoded: package.mlsEncoded())
		#expect(decoded.leafNode.source == .update)
		Self.expect(
			MLS.GroupError.wrongLeafNodeSource, resolving: decoded,
			using: signer.provider)
	}

	@Test("A KeyPackage with a commit leaf is rejected")
	func commitLeafInKeyPackageIsRejected() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let package = try Self.faceFailingPackage(.commitSource, signer: signer)
		let decoded = try Slim.KeyPackage(mlsEncoded: package.mlsEncoded())
		Self.expect(
			MLS.GroupError.wrongLeafNodeSource, resolving: decoded,
			using: signer.provider)
	}

	// MARK: Batch signature and resolution

	@Test("A batch signature whose reference does not match is never used")
	func substitutedBatchSignatureIsUnresolved() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let batch = try Fixture.handBatch(signer)
		var carrier = batch.carrier
		carrier.signatures = [Slim.Signature(Data(repeating: 0xEE, count: 64))]
		let error = #expect(throws: Slim.UnresolvedReferences.self) {
			try Slim.ResolvedKeyPackage(
				resolving: batch.keyPackages[0],
				from: Fixture.resolver(carrier, using: signer.provider),
				using: signer.provider)
		}
		#expect(
			error?.missing == [
				Slim.ReferenceID(batch.keyPackages[0].leafNode.signatureRef)
			])
	}

	@Test("A proof that reconstructs another root fails the batch signature")
	func proofForAnotherRootFailsBatchSignature() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let first = try Fixture.handBatch(signer, count: 2)
		let second = try Fixture.handBatch(signer, count: 2)
		var package = first.keyPackages[0]
		package.leafNode = try package.leafNode.replacing(
			proof: .some(second.keyPackages[0].leafNode.proof))
		let resolved = try Slim.ResolvedKeyPackage(
			resolving: package, from: first.resolver(), using: signer.provider)
		expectSignatureFailure { try Self.validate(resolved, signer: signer) }
	}

	@Test("A batch signature that does not verify under the leaf's signature key is rejected")
	func batchSignatureFromAnotherKeyIsRejected() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let forged = try Fixture.handBatch(
			signer, signingWith: Fixture.Signer(Self.suiteOne))
		let resolved = try forged.resolved()
		expectSignatureFailure { try Self.validate(resolved, signer: signer) }
	}

	@Test("A package whose signature key is not supplied is unresolved, not invalid")
	func unresolvedSignatureKeyIsUnresolved() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let batch = try Fixture.handBatch(signer)
		var carrier = batch.carrier
		carrier.signaturePublicKeys = []
		let error = #expect(throws: Slim.UnresolvedReferences.self) {
			try Slim.ResolvedKeyPackage(
				resolving: batch.keyPackages[0],
				from: Fixture.resolver(carrier, using: signer.provider),
				using: signer.provider)
		}
		#expect(
			error?.missing == [
				Slim.ReferenceID(batch.keyPackages[0].leafNode.signatureKeyRef)
			])
	}

	@Test("A package of another version or cipher suite than the provider fails to resolve")
	func versionAndCipherSuiteMustMatchProvider() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let provider = signer.provider
		let version = try Fixture.handBatch(signer, version: .init(id: 2))
		Self.expect(
			MLS.GroupError.protocolVersionMismatch, resolving: version.keyPackages[0],
			from: try version.resolver(), using: provider)
		let suite = try Fixture.handBatch(signer, cipherSuite: .init(id: 0x0003))
		Self.expect(
			MLS.GroupError.cipherSuiteMismatch, resolving: suite.keyPackages[0],
			from: try suite.resolver(), using: provider)
	}

	@Test("A resolved package of another version or cipher suite than the group is rejected")
	func versionAndCipherSuiteMustMatchGroup() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let resolved = try Fixture.handBatch(signer).resolved()
		#expect(throws: MLS.GroupError.protocolVersionMismatch) {
			try Self.validate(
				resolved, signer: signer, group: Self.group(version: .init(id: 2)))
		}
		#expect(throws: MLS.GroupError.cipherSuiteMismatch) {
			try Self.validate(
				resolved, signer: signer, group: Self.group(.init(id: 0x0003)))
		}
	}

	@Test("A package whose init key is its leaf key is rejected")
	func initKeyEqualToLeafKeyIsRejected() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let key = try signer.hpkePublicKey()
		let batch = try Self.batch(signer) {
			$0.initKey = key
			$0.encryptionKey = key
		}
		Self.expect(
			MLS.GroupError.keyPackageInitKeyReused, resolving: batch.keyPackages[0],
			from: try batch.resolver(), using: signer.provider)
		let entry = Slim.KeyPackage.BatchEntry(
			initKey: key, encryptionKey: key,
			lifetime: MLS.Lifetime(notBefore: 0, notAfter: .max),
			capabilities: Fixture.capabilities(signer.suite, extensions: []))
		let reused = MLS.GroupError.keyPackageInitKeyReused
		#expect(throws: reused) {
			try Slim.KeyPackage.makeBatch(
				[entry], signatureKey: signer.publicKey,
				credential: signer.credential, sign: signer.signingClosure,
				using: signer.provider)
		}
	}

	// MARK: RFC 9420 §10.1 policy and keys

	@Test("RFC 9420 §7.3 leaf policy applies to the package's leaf")
	func leafPolicyAppliesToKeyPackage() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		func resolved(_ edit: (inout Fixture.BatchEntry) -> Void = { _ in }) throws
			-> Slim.ResolvedKeyPackage
		{
			try Self.batch(signer, edit: edit).resolved()
		}

		let timed = try resolved {
			$0.lifetime = MLS.Lifetime(notBefore: 100, notAfter: 200)
		}
		try Self.validate(timed, signer: signer, currentTime: nil)
		try Self.validate(timed, signer: signer, currentTime: 150)
		#expect(throws: MLS.GroupError.leafNodeLifetimeOutOfRange) {
			try Self.validate(timed, signer: signer, currentTime: 300)
		}

		let unlisted = try resolved {
			$0.capabilities = Fixture.capabilities(signer.suite, extensions: [])
		}
		#expect(
			throws: MLS.GroupError.unsupportedExtensionInLeaf(
				Fixture.appDataDictionaryType)
		) {
			try Self.validate(unlisted, signer: signer)
		}

		// Leaf policy is judged before the batch signature.
		let forged = try Fixture.handBatch(
			signer,
			entries: [
				{
					var entry = try Fixture.entry(signer)
					entry.lifetime = MLS.Lifetime(notBefore: 100, notAfter: 200)
					return entry
				}()
			], signingWith: Fixture.Signer(Self.suiteOne))
		#expect(throws: MLS.GroupError.leafNodeLifetimeOutOfRange) {
			try Self.validate(try forged.resolved(), signer: signer, currentTime: 300)
		}

		let plain = try resolved()
		#expect(throws: MLS.GroupError.memberCredentialUnsupportedByLeaf) {
			try Self.validate(
				plain, signer: signer,
				roster: Self.roster(credentialTypes: [.init(.basic), Self.x509]))
		}
		#expect(throws: MLS.GroupError.requiredCapabilitiesNotMet) {
			try Self.validate(
				plain, signer: signer,
				roster: Self.roster(
					requirements: MLS.RequiredCapabilities(
						extensionTypes: [.init(rawValue: 0x7F77)])))
		}
	}

	@Test("A resolved init or leaf HPKE key that is not a valid key is rejected")
	func resolvedKeysAreValidated() throws {
		let signer = try Fixture.Signer(Self.suiteOne)
		let invalid = MLS.HpkePublicKey(Data([1, 2, 3]))
		func expectInvalidKey(_ resolved: Slim.ResolvedKeyPackage) {
			do {
				try Self.validate(resolved, signer: signer)
				Issue.record("an invalid key was accepted")
			} catch MLS.CryptoError.invalidPublicKey {
			} catch {
				Issue.record("expected invalidPublicKey, got \(error)")
			}
		}
		expectInvalidKey(try Self.batch(signer) { $0.initKey = invalid }.resolved())
		expectInvalidKey(try Self.batch(signer) { $0.encryptionKey = invalid }.resolved())

		// Keys come last: a forged batch signature is reported first.
		let forged = try Fixture.handBatch(
			signer,
			entries: [
				{
					var entry = try Fixture.entry(signer)
					entry.encryptionKey = invalid
					return entry
				}()
			], signingWith: Fixture.Signer(Self.suiteOne))
		expectSignatureFailure { try Self.validate(try forged.resolved(), signer: signer) }

		// A key that was never supplied is not validated.
		let valid = try Fixture.handBatch(signer)
		var carrier = valid.carrier
		carrier.hpkePublicKeys = []
		let bare = try Slim.ResolvedKeyPackage(
			resolving: valid.keyPackages[0],
			from: Fixture.resolver(carrier, using: signer.provider),
			using: signer.provider)
		try Self.validate(bare, signer: signer)
	}

	@Test("RFC 9420 KeyPackage bytes fail to decode or are invalid, never unresolved")
	func rfc9420KeyPackageIsRejected() throws {
		// RFC 9420 §10.1: version, cipher_suite, init_key, leaf_node, extensions, signature.
		var writer = MLS.Writer()
		writer.writeUInt16(1)
		writer.writeUInt16(Self.suiteOne.id)
		try writer.writeOpaque(Data(repeating: 0x01, count: 32))
		try writer.writeOpaque(Data(repeating: 0x02, count: 32))
		try writer.writeOpaque(Data(repeating: 0x03, count: 32))
		try writer.encode(MLS.Credential.basic(identity: Data("rfc".utf8)))
		try writer.encode(Fixture.capabilities(Self.suiteOne))
		try writer.encode(
			MLS.LeafNodeSource.keyPackage(.init(notBefore: 0, notAfter: .max)))
		try writer.encodeExtensionList([])
		try writer.writeOpaque(Data(repeating: 0x04, count: 64))
		try writer.encodeExtensionList([])
		try writer.writeOpaque(Data(repeating: 0x05, count: 64))
		let bytes = writer.data

		// Not a Slim wire format either way.
		var message = MLS.Writer()
		message.writeUInt16(1)
		message.writeUInt16(MLS.WireFormat.keyPackage.id)
		let framed = message.data + bytes
		#expect(throws: (any Error).self) { try Slim.Message(mlsEncoded: framed) }

		// The RFC 9420 init_key and leaf encryption_key opaque fields read as a
		// Slim extension list, so it never decodes.
		#expect(throws: (any Error).self) { try Slim.KeyPackage(mlsEncoded: bytes) }
	}
}
