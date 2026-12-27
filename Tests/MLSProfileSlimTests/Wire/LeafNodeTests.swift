import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSProfileSlim
import MLSTreeMath
import MLSVocabulary
import Testing

@Suite("SlimLeafNode (draft-robert-mls-slim-01 §5.1)")
struct LeafNodeTests {
	typealias Slim = MLS.Slim

	static func ref<T: Slim.Referenceable>(_ byte: UInt8, _ count: Int = 32) -> Slim.Ref<T> {
		Slim.Ref(Data(repeating: byte, count: count))
	}

	static let capabilities = MLS.Capabilities(
		versions: [.mls10], cipherSuites: [.init(id: 0x0001), .init(id: 0x0007)],
		extensions: [], proposals: [], credentials: [.init(.basic)])
	static let lifetime = MLS.Lifetime(
		notBefore: 0x0102_0304_0506_0708, notAfter: 0x1112_1314_1516_1718)
	static let extensions = [
		MLS.Extension(type: .init(rawValue: 0xF001), data: Data([0xAA, 0xBB]))
	]
	static let keyPackageSource = MLS.LeafNodeSource.keyPackage(lifetime)
	static let commitSource = MLS.LeafNodeSource.commit(
		parentHash: Data(repeating: 0x77, count: 16))
	static let inGroup = Slim.LeafNode.Placement.inGroup(
		groupID: Data("group".utf8), leafIndex: MLS.LeafIndex(value: 3))
	static let proof = Slim.KeyPackageMerkleProof(
		leafIndex: 2, treeSize: 5,
		path: [Data(repeating: 0x55, count: 32), Data(repeating: 0x66, count: 32)])

	/// Refs are 0x11, 0x22, 0x33 and, for the signature, 0x44 repeated
	/// `refLength` times: 32 matches the known answers; the suite hash
	/// lengths exercise 48 and 64.
	static func tbs(
		_ source: MLS.LeafNodeSource, placement: Slim.LeafNode.Placement,
		refLength: Int = 32,
		extensions: [MLS.Extension] = extensions
	) throws -> Slim.LeafNodeTBS {
		try Slim.LeafNodeTBS(
			encryptionKeyRef: ref(0x11, refLength),
			signatureKeyRef: ref(0x22, refLength),
			credentialRef: ref(0x33, refLength), capabilities: capabilities,
			source: source, extensions: extensions, placement: placement)
	}

	static func leaf(
		_ source: MLS.LeafNodeSource, refLength: Int = 32
	) throws -> Slim.LeafNode {
		var isKeyPackage = false
		if case .keyPackage = source { isKeyPackage = true }
		return try Slim.LeafNode(
			tbs: tbs(
				source, placement: isKeyPackage ? .keyPackage : inGroup,
				refLength: refLength),
			signatureRef: ref(0x44, refLength), proof: isKeyPackage ? proof : nil)
	}

	static let sources: [MLS.LeafNodeSource] = [keyPackageSource, .update, commitSource]

	@Test(
		"each source round-trips and re-encodes to the same bytes",
		arguments: Fixture.suites)
	func roundTripEachSource(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		let refLength = try provider.hash(Data()).count
		for source in Self.sources {
			let leaf = try Self.leaf(source, refLength: refLength)
			let bytes = try leaf.mlsEncoded()
			let decoded = try Slim.LeafNode(mlsEncoded: bytes)
			#expect(decoded == leaf)
			#expect(try decoded.mlsEncoded() == bytes)
		}
	}

	@Test(
		"encoding known answer: refs, select arm, extensions, SignatureRef, proof",
		arguments: [
			(
				Self.keyPackageSource,
				"""
				201111111111111111111111111111111111111111111111111111111111111111202222222222222222222222222222\
				222222222222222222222222222222222222203333333333333333333333333333333333333333333333333333333333\
				33333302000104000100070000020001010102030405060708111213141516171805f00102aabb204444444444444444\
				444444444444444444444444444444444444444444444444000000020000000540422055555555555555555555555555\
				555555555555555555555555555555555555552066666666666666666666666666666666666666666666666666666666\
				66666666
				"""
			),
			(
				MLS.LeafNodeSource.update,
				"""
				201111111111111111111111111111111111111111111111111111111111111111202222222222222222222222222222\
				222222222222222222222222222222222222203333333333333333333333333333333333333333333333333333333333\
				333333020001040001000700000200010205f00102aabb20444444444444444444444444444444444444444444444444\
				4444444444444444
				"""
			),
			(
				Self.commitSource,
				"""
				201111111111111111111111111111111111111111111111111111111111111111202222222222222222222222222222\
				222222222222222222222222222222222222203333333333333333333333333333333333333333333333333333333333\
				3333330200010400010007000002000103107777777777777777777777777777777705f00102aabb2044444444444444\
				44444444444444444444444444444444444444444444444444
				"""
			),
		])
	func encodingKnownAnswer(source: MLS.LeafNodeSource, expectedHex: String) throws {
		let leaf = try Self.leaf(source)
		#expect(try leaf.mlsEncoded() == Data(hex: expectedHex))
		#expect(try Slim.LeafNode(mlsEncoded: Data(hex: expectedHex)) == leaf)
	}

	/// Offset of `leaf_node_source` in the known-answer leaves: three 33-byte
	/// refs, then 13 bytes of capabilities.
	private static let sourceOffset = 3 * 33 + 13

	@Test("an unknown leaf_node_source is rejected")
	func unknownSourceRejected() throws {
		var bytes = try Self.leaf(.update).mlsEncoded()
		bytes[Self.sourceOffset] = 4
		#expect(throws: MLS.WireError.unknownLeafNodeSource(4)) {
			try Slim.LeafNode(mlsEncoded: bytes)
		}
	}

	@Test(
		"an update or commit leaf followed by proof bytes leaves trailing bytes",
		arguments: [MLS.LeafNodeSource.update, Self.commitSource])
	func proofOnNonKeyPackageLeafRejected(source: MLS.LeafNodeSource) throws {
		let proofBytes = try Self.proof.mlsEncoded()
		let bytes = try Self.leaf(source).mlsEncoded() + proofBytes
		#expect(throws: MLS.CodecError.trailingBytes(proofBytes.count)) {
			try Slim.LeafNode(mlsEncoded: bytes)
		}
	}

	@Test("a key_package leaf with an absent or truncated proof is rejected")
	func keyPackageLeafWithoutProofRejected() throws {
		let bytes = try Self.leaf(Self.keyPackageSource).mlsEncoded()
		let proofLength = try Self.proof.mlsEncoded().count
		let withoutProof = bytes.dropLast(proofLength)
		#expect(throws: MLS.CodecError.self) { try Slim.LeafNode(mlsEncoded: withoutProof) }
		#expect(throws: MLS.CodecError.self) {
			try Slim.LeafNode(mlsEncoded: bytes.dropLast())
		}
	}

	@Test("duplicate extension types are rejected")
	func duplicateExtensionTypesRejected() throws {
		let duplicated = Self.extensions + Self.extensions
		let duplicate = MLS.WireError.duplicateExtensionType(.init(rawValue: 0xF001))
		#expect(throws: duplicate) {
			try Self.tbs(.update, placement: Self.inGroup, extensions: duplicated)
				.mlsEncoded()
		}
		// The same leaf with its single extension doubled on the wire: the
		// `update` source has no payload, so the extension list follows it.
		let bytes = try Self.leaf(.update).mlsEncoded()
		let listStart = Self.sourceOffset + 1
		let entry = Data(hex: "f00102aabb")
		#expect(bytes[listStart] == UInt8(entry.count))
		var doubled = Data(bytes[..<listStart])
		doubled.append(UInt8(2 * entry.count))
		doubled.append(entry)
		doubled.append(entry)
		doubled.append(bytes[(listStart + 1 + entry.count)...])
		#expect(throws: duplicate) { try Slim.LeafNode(mlsEncoded: doubled) }
	}

	@Test("the init refuses a proof that disagrees with the source")
	func initRefusesProofSourceMismatch() throws {
		let keyPackage = try Self.tbs(Self.keyPackageSource, placement: .keyPackage)
		let update = try Self.tbs(.update, placement: Self.inGroup)
		#expect(throws: Slim.LeafNodeError.proofDoesNotMatchSource) {
			try Slim.LeafNode(tbs: keyPackage, signatureRef: Self.ref(0x44), proof: nil)
		}
		#expect(throws: Slim.LeafNodeError.proofDoesNotMatchSource) {
			try Slim.LeafNode(
				tbs: update, signatureRef: Self.ref(0x44), proof: Self.proof)
		}
	}

	@Test("KeyPackageMerkleProof round-trips; its path is a vector of opaque<V>")
	func merkleProofRoundTrip() throws {
		let expected = Data(
			hex:
				"""
				000000020000000540422055555555555555555555555555555555555555555555555555555555555555552066666666\
				66666666666666666666666666666666666666666666666666666666
				"""
		)
		#expect(try Self.proof.mlsEncoded() == expected)
		#expect(try Slim.KeyPackageMerkleProof(mlsEncoded: expected) == Self.proof)
		let empty = Slim.KeyPackageMerkleProof(leafIndex: 0, treeSize: 1, path: [])
		#expect(try empty.mlsEncoded() == Data(hex: "00000000" + "00000001" + "00"))
		#expect(try Slim.KeyPackageMerkleProof(mlsEncoded: empty.mlsEncoded()) == empty)
	}

	@Test(
		"TBS known answer: key_package omits group binding, update and commit append group_id and leaf_index",
		arguments: [
			(
				Self.keyPackageSource, Slim.LeafNode.Placement.keyPackage,
				"""
				201111111111111111111111111111111111111111111111111111111111111111202222222222222222222222222222\
				222222222222222222222222222222222222203333333333333333333333333333333333333333333333333333333333\
				33333302000104000100070000020001010102030405060708111213141516171805f00102aabb
				"""
			),
			(
				MLS.LeafNodeSource.update, Self.inGroup,
				"""
				201111111111111111111111111111111111111111111111111111111111111111202222222222222222222222222222\
				222222222222222222222222222222222222203333333333333333333333333333333333333333333333333333333333\
				333333020001040001000700000200010205f00102aabb0567726f757000000003
				"""
			),
			(
				Self.commitSource, Self.inGroup,
				"""
				201111111111111111111111111111111111111111111111111111111111111111202222222222222222222222222222\
				222222222222222222222222222222222222203333333333333333333333333333333333333333333333333333333333\
				3333330200010400010007000002000103107777777777777777777777777777777705f00102aabb0567726f75700000\
				0003
				"""
			),
		])
	func toBeSignedKnownAnswerPerPlacement(
		source: MLS.LeafNodeSource, placement: Slim.LeafNode.Placement, expectedHex: String
	) throws {
		let tbs = try Self.leaf(source).toBeSigned(placement: placement)
		#expect(try tbs.mlsEncoded() == Data(hex: expectedHex))
		#expect(try Self.tbs(source, placement: placement) == tbs)
	}

	@Test("two leaves differing only in signature and proof have equal TBS bytes")
	func toBeSignedIgnoresSignatureAndProof() throws {
		let tbs = try Self.tbs(Self.keyPackageSource, placement: .keyPackage)
		let other = Slim.KeyPackageMerkleProof(leafIndex: 0, treeSize: 1, path: [])
		let first = try Slim.LeafNode(
			tbs: tbs, signatureRef: Self.ref(0x44), proof: Self.proof)
		let second = try Slim.LeafNode(tbs: tbs, signatureRef: Self.ref(0x99), proof: other)
		#expect(first != second)
		#expect(
			try first.toBeSigned(placement: .keyPackage).mlsEncoded()
				== second.toBeSigned(placement: .keyPackage).mlsEncoded())
	}

	@Test(
		"a key_package leaf placed in a group encodes no group binding and equals its KeyPackage TBS"
	)
	func keyPackageLeafInGroupHasNoBinding() throws {
		let leaf = try Self.leaf(Self.keyPackageSource)
		let inGroup = try leaf.toBeSigned(placement: Self.inGroup)
		let inKeyPackage = try leaf.toBeSigned(placement: .keyPackage)
		#expect(inGroup == inKeyPackage)
		#expect(try inGroup.mlsEncoded() == inKeyPackage.mlsEncoded())
		#expect(
			try Self.tbs(Self.keyPackageSource, placement: Self.inGroup) == inKeyPackage
		)
	}

	@Test("toBeSigned then init(tbs:signatureRef:proof:) rebuilds the same leaf")
	func leafRebuildsFromItsTBS() throws {
		for source in Self.sources {
			let leaf = try Self.leaf(source)
			var isKeyPackage = false
			if case .keyPackage = source { isKeyPackage = true }
			let tbs = try leaf.toBeSigned(
				placement: isKeyPackage ? .keyPackage : Self.inGroup)
			#expect(
				try Slim.LeafNode(
					tbs: tbs, signatureRef: leaf.signatureRef, proof: leaf.proof
				)
					== leaf)
		}
	}

	@Test(
		"an update or commit leaf placed in a KeyPackage is refused",
		arguments: [MLS.LeafNodeSource.update, Self.commitSource])
	func groupSourcedLeafInKeyPackageRefused(source: MLS.LeafNodeSource) throws {
		#expect(throws: Slim.LeafNodeError.sourceNotKeyPackage) {
			try Self.tbs(source, placement: .keyPackage)
		}
		let leaf = try Self.leaf(source)
		#expect(throws: Slim.LeafNodeError.sourceNotKeyPackage) {
			try leaf.toBeSigned(placement: .keyPackage)
		}
	}
}
