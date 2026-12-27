import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSProfileSlim
import MLSVocabulary
import Testing

@Suite("SlimKeyPackage (draft-robert-mls-slim-01 §7, §7.2)")
struct KeyPackageTests {
	typealias Slim = MLS.Slim

	/// `init_key_ref` is 0xAA repeated 32 times and the one extension is type
	/// 0xF002 with data 0xCC, so the known answers hold for any suite id.
	static func outer(suite: UInt16 = 0x0001) -> Slim.OuterKeyPackage {
		Slim.OuterKeyPackage(
			version: .mls10, cipherSuite: .init(id: suite),
			initKeyRef: LeafNodeTests.ref(0xAA),
			extensions: [
				MLS.Extension(type: .init(rawValue: 0xF002), data: Data([0xCC]))
			])
	}

	static func keyPackage(suite: UInt16 = 0x0001) throws -> Slim.KeyPackage {
		Slim.KeyPackage(
			outerKeyPackage: outer(suite: suite),
			leafNode: try LeafNodeTests.leaf(LeafNodeTests.keyPackageSource))
	}

	@Test(
		"OuterKeyPackage and KeyPackage round-trip and re-encode to the same bytes",
		arguments: Fixture.suites)
	func roundTrip(suite: MLS.CipherSuite) throws {
		let outer = Self.outer(suite: suite.id)
		let outerBytes = try outer.mlsEncoded()
		#expect(try Slim.OuterKeyPackage(mlsEncoded: outerBytes) == outer)
		let keyPackage = try Self.keyPackage(suite: suite.id)
		let bytes = try keyPackage.mlsEncoded()
		let decoded = try Slim.KeyPackage(mlsEncoded: bytes)
		#expect(decoded == keyPackage)
		#expect(try decoded.mlsEncoded() == bytes)
		#expect(bytes.starts(with: outerBytes))
	}

	@Test("a KeyPackage with trailing bytes or a non-canonical field is rejected")
	func nonCanonicalRejected() throws {
		let bytes = try Self.keyPackage().mlsEncoded()
		#expect(throws: MLS.CodecError.trailingBytes(1)) {
			try Slim.KeyPackage(mlsEncoded: bytes + [0x00])
		}
		// A non-minimal length for init_key_ref (0x4020 for 0x20).
		var padded = Array(bytes)
		padded.replaceSubrange(4..<5, with: [0x40, 0x20])
		#expect(throws: MLS.CodecError.nonMinimalLength(value: 0x20, encodedBytes: 2)) {
			try Slim.KeyPackage(mlsEncoded: padded)
		}
		#expect(throws: MLS.CodecError.self) {
			try Slim.KeyPackage(mlsEncoded: bytes.dropLast())
		}
	}

	@Test("duplicate extension types in OuterKeyPackage are rejected")
	func outerDuplicateExtensionTypesRejected() throws {
		var outer = Self.outer()
		outer.extensions += outer.extensions
		let duplicate = MLS.WireError.duplicateExtensionType(.init(rawValue: 0xF002))
		#expect(throws: duplicate) { try outer.mlsEncoded() }
		var bytes = try Self.outer().mlsEncoded()
		let entry = bytes.suffix(4)
		bytes.replaceSubrange((bytes.count - 5)..., with: Data([8]) + entry + entry)
		#expect(throws: duplicate) { try Slim.OuterKeyPackage(mlsEncoded: bytes) }
	}

	@Test(
		"KeyPackageRef is RefHash(\"MLS 1.0 SlimMLS KeyPackage Reference\", Encode(kp)), known answer",
		arguments: [
			(
				UInt16(0x0001),
				"8da5e4cc5e3455b32a6be88129dc21fe3831aa9b50ef298abf19a36fe97d1ff3"
			),
			(
				UInt16(0x0007),
				"bbd32071d1b3bdfa04272892f6c1c764633e922a5491abf8a59e2db779be8b93ad6b05cd8eec54d3e8f994f04445df2b"
			),
			(
				UInt16(0x0005),
				"b927f94dbabe15c549f79e5a8bbf148c31e687efef188409f2c221bd8e9559131b961042f077b742fe28447051d08b24f2eb3f81e9fdcdf86d1389196d69ae4c"
			),
		])
	func keyPackageRefKnownAnswer(suite: UInt16, expectedHex: String) throws {
		let provider = try Fixture.provider(.init(id: suite))
		let ref = try Slim.KeyPackageRef.compute(
			for: Self.keyPackage(suite: suite), using: provider)
		#expect(ref.value == Data(hex: expectedHex))
	}

	@Test(
		"OuterKeyPackageHash is the unlabelled suite hash of Encode(outer), known answer",
		arguments: [
			(
				UInt16(0x0001),
				"d5656dcd90eab72553b7e45dcf135c63fbc5f397211eb8137a52788dd0e987ca"
			),
			(
				UInt16(0x0007),
				"a3b366c0932f2d8410f4ce17577ef891642a07c96c128f8d7144164ec9e091f7faadd36caa1e83764a63eabe44822cdd"
			),
			(
				UInt16(0x0005),
				"ecb819e2f2bb0a6fe3c936aa5db16f4e77409b59f8c639d716350019bbe6900a7b9e7d5ff447e65b7f36cd998b7d4d42005d8cc1126e10ec678192d2785c8141"
			),
		])
	func outerKeyPackageHashKnownAnswer(suite: UInt16, expectedHex: String) throws {
		let provider = try Fixture.provider(.init(id: suite))
		let hash = try Slim.OuterKeyPackageHash.compute(
			for: Self.outer(suite: suite), using: provider)
		#expect(hash.value == Data(hex: expectedHex))
		// opaque<V>: a one-byte length below 64, else two bytes with prefix 0b01.
		let prefix: [UInt8] =
			hash.value.count < 64
			? [UInt8(hash.value.count)] : [0x40, UInt8(hash.value.count)]
		#expect(try hash.mlsEncoded() == Data(prefix) + hash.value)
		#expect(try Slim.OuterKeyPackageHash(mlsEncoded: hash.mlsEncoded()) == hash)
	}

	@Test("OuterKeyPackageHash embeds in app_data_dictionary under 0x8001 and round-trips")
	func outerKeyPackageHashComponentRoundTrip() throws {
		#expect(
			Slim.Draft01.ComponentID.outerKeyPackageHash
				== MLS.Extensions.ComponentID(0x8001))
		let provider = try Fixture.provider(.init(id: 0x0001))
		let hash = try Slim.OuterKeyPackageHash.compute(for: Self.outer(), using: provider)
		let dictionary = MLS.Extensions.AppDataDictionary([
			Slim.Draft01.ComponentID.outerKeyPackageHash: try hash.mlsEncoded()
		])
		let tbs = try LeafNodeTests.tbs(
			LeafNodeTests.keyPackageSource, placement: .keyPackage,
			extensions: [
				MLS.Extension(
					type: .init(
						rawValue: MLS.Extensions.AppDataDictionary
							.extensionType),
					data: try dictionary.mlsEncoded())
			])
		let leaf = try Slim.LeafNode(
			tbs: tbs, signatureRef: LeafNodeTests.ref(0x44), proof: LeafNodeTests.proof)
		let decoded = try Slim.LeafNode(mlsEncoded: leaf.mlsEncoded())
		let extensionData = try #require(decoded.extensions.first).data
		let components = try MLS.Extensions.AppDataDictionary(mlsEncoded: extensionData)
			.components
		let component = try #require(
			components[Slim.Draft01.ComponentID.outerKeyPackageHash])
		#expect(try Slim.OuterKeyPackageHash(mlsEncoded: component) == hash)
	}

	@Test("KeyPackageBatchTBS encoding known answer")
	func batchTBSKnownAnswer() throws {
		let tbs = Slim.KeyPackageBatchTBS(
			version: .mls10, cipherSuite: .init(id: 0x0001),
			signatureKeyRef: LeafNodeTests.ref(0x22), treeSize: 3,
			merkleRoot: Data(repeating: 0x99, count: 32))
		let expected = Data(
			hex:
				"""
				000100012022222222222222222222222222222222222222222222222222222222222222220000000320999999999999\
				9999999999999999999999999999999999999999999999999999
				"""
		)
		#expect(try tbs.mlsEncoded() == expected)
	}

	@Test(
		"the Merkle leaf hash is HashWithLabel(\"SlimKeyPackageLeaf\", Encode(TBS))",
		arguments: [
			(
				UInt16(0x0001),
				"9a6b8b03c47607daf836766dcd62b241d23d6c8c088364645c9d64a326e5e988"
			),
			(
				UInt16(0x0007),
				"999c2468f5e04f8e7c1ed15f045eed33b3ac0c8adeca240297bddbabb0da902722dc47a08945d1c0fcd64a288706ac27"
			),
			(
				UInt16(0x0005),
				"e4d0145bc6828d36a67e27f72df5a86cc2f6887aa7f4d9270ff392fc4fb93c4e00869c4c3735fc87406e17a86cc6c74458d241409da1ece20d2aa174397bc4e7"
			),
		])
	func merkleLeafHashIsLabelledHashOfTBS(suite: UInt16, expectedHex: String) throws {
		let provider = try Fixture.provider(.init(id: suite))
		let tbs = try LeafNodeTests.tbs(
			LeafNodeTests.keyPackageSource, placement: .keyPackage)
		#expect(try tbs.merkleLeafHash(using: provider) == Data(hex: expectedHex))
	}

	@Test(
		"a three-package batch: every leaf's proof reconstructs the batch root",
		arguments: Fixture.suites)
	func batchProofsReconstructRoot(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		let refLength = try provider.hash(Data()).count
		let outers = (0..<3).map { index in
			Slim.OuterKeyPackage(
				version: .mls10, cipherSuite: suite,
				initKeyRef: LeafNodeTests.ref(UInt8(0xA0 + index), refLength),
				extensions: [])
		}
		let tbsList = try outers.map { outer in
			let hash = try Slim.OuterKeyPackageHash.compute(for: outer, using: provider)
			let dictionary = MLS.Extensions.AppDataDictionary([
				Slim.Draft01.ComponentID.outerKeyPackageHash: try hash.mlsEncoded()
			])
			return try LeafNodeTests.tbs(
				LeafNodeTests.keyPackageSource, placement: .keyPackage,
				refLength: refLength,
				extensions: [
					MLS.Extension(
						type: .init(
							rawValue: MLS.Extensions.AppDataDictionary
								.extensionType),
						data: try dictionary.mlsEncoded())
				])
		}
		let leafHashes = try tbsList.map { try $0.merkleLeafHash(using: provider) }
		let root = try Slim.KeyPackageMerkle.root(over: leafHashes, using: provider)
		for (index, (outer, tbs)) in zip(outers, tbsList).enumerated() {
			let proof = try Slim.KeyPackageMerkle.proof(
				forLeafAt: UInt32(index), in: leafHashes, using: provider)
			let leaf = try Slim.LeafNode(
				tbs: tbs, signatureRef: LeafNodeTests.ref(0x44, refLength),
				proof: proof)
			let received = try Slim.KeyPackage(
				mlsEncoded: Slim.KeyPackage(outerKeyPackage: outer, leafNode: leaf)
					.mlsEncoded())
			let receivedHash = try received.leafNode.toBeSigned(placement: .keyPackage)
				.merkleLeafHash(using: provider)
			let proofReceived = try #require(received.leafNode.proof)
			#expect(
				try Slim.KeyPackageMerkle.reconstructedRoot(
					from: proofReceived, leafHash: receivedHash, using: provider
				) == root)
		}
	}
}
