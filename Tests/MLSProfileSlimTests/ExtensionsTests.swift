import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSProfileSlim
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import Testing

@Suite("slim_mls, slim_ratchet_tree and slim_external_pub (draft-robert-mls-slim-01 §12-§14)")
struct ExtensionsTests {
	typealias Slim = MLS.Slim

	private static func varintPrefix(_ count: Int) -> [UInt8] {
		count < 0x40 ? [UInt8(count)] : [0x40 | UInt8(count >> 8), UInt8(count & 0xFF)]
	}

	@Test("the slim_mls extension is type 0x000C with an empty body")
	func slimMLSExtensionHasEmptyBody() throws {
		#expect(Slim.slimMLSExtension.type == Slim.Draft01.ExtensionType.slimMLS)
		#expect(Slim.slimMLSExtension.type.rawValue == 0x000C)
		#expect(Slim.slimMLSExtension.data.isEmpty)
		#expect(try Slim.slimMLSExtension.mlsEncoded() == Data([0x00, 0x0C, 0x00]))
	}

	@Test(
		"SlimExternalPub is exactly an opaque<V> HPKEPublicKeyRef",
		arguments: Fixture.suites)
	func externalPubKnownAnswer(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		let nh = try provider.hash(Data()).count
		let refBytes = [UInt8](repeating: 0xAB, count: nh)
		let extPub = Slim.ExternalPub(externalPubRef: Slim.HPKEPublicKeyRef(Data(refBytes)))
		let expected = Data(Self.varintPrefix(nh) + refBytes)
		#expect(try extPub.mlsEncoded() == expected)
		#expect(try Slim.ExternalPub(mlsEncoded: expected) == extPub)
	}

	@Test(
		"a slim ratchet tree of parents and blanks round-trips with node-type octets",
		arguments: Fixture.suites)
	func ratchetTreeParentsAndBlanksRoundTrip(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		let nh = try provider.hash(Data()).count
		let parentA = MLS.TreeKEM.ParentNode<Slim.HPKEPublicKeyRef>(
			encryptionKey: Slim.HPKEPublicKeyRef(Data(repeating: 0x11, count: nh)),
			parentHash: Data([0xAA, 0xBB]),
			unmergedLeaves: [MLS.LeafIndex(value: 0), MLS.LeafIndex(value: 2)])
		let parentB = MLS.TreeKEM.ParentNode<Slim.HPKEPublicKeyRef>(
			encryptionKey: Slim.HPKEPublicKeyRef(Data(repeating: 0x33, count: nh)),
			parentHash: Data(),
			unmergedLeaves: [])
		let nodes: [Slim.Node?] = [nil, .parent(parentA), nil, .parent(parentB)]
		let encoded = try Slim.encodeRatchetTree(nodes)
		let decoded = try Slim.decodeRatchetTree(encoded)
		#expect(decoded == nodes)
		#expect(try Slim.encodeRatchetTree(decoded) == encoded)
	}

	@Test(
		"a slim ratchet tree is a vector of presence octet, node type, then node",
		arguments: Fixture.suites)
	func ratchetTreeKnownAnswer(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		let nh = try provider.hash(Data()).count
		let keyBytes = [UInt8](repeating: 0x22, count: nh)
		let parent = MLS.TreeKEM.ParentNode<Slim.HPKEPublicKeyRef>(
			encryptionKey: Slim.HPKEPublicKeyRef(Data(keyBytes)),
			parentHash: Data([0xDE, 0xAD]),
			unmergedLeaves: [MLS.LeafIndex(value: 1)])
		let nodes: [Slim.Node?] = [nil, .parent(parent)]

		let parentPayload: [UInt8] =
			[0x01, 0x02]
			+ Self.varintPrefix(nh) + keyBytes
			+ [0x02, 0xDE, 0xAD]
			+ [0x04, 0x00, 0x00, 0x00, 0x01]
		let body: [UInt8] = [0x00] + parentPayload
		let expected = Data(Self.varintPrefix(body.count) + body)

		#expect(try Slim.encodeRatchetTree(nodes) == expected)
		#expect(try Slim.decodeRatchetTree(expected) == nodes)
	}

	@Test("a slim ratchet tree with leaves round-trips", arguments: Fixture.suites)
	func ratchetTreeWithLeavesRoundTrip(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		let nh = try provider.hash(Data()).count
		let caps = MLS.Capabilities(
			versions: [.mls10], cipherSuites: [suite],
			extensions: [], proposals: [], credentials: [.init(.basic)])
		let lifetime = MLS.Lifetime(notBefore: 10, notAfter: 20)
		let kpTBS = try Slim.LeafNodeTBS(
			encryptionKeyRef: Slim.HPKEPublicKeyRef(Data(repeating: 0x11, count: nh)),
			signatureKeyRef: Slim.SignaturePublicKeyRef(
				Data(repeating: 0x22, count: nh)),
			credentialRef: Slim.CredentialRef(Data(repeating: 0x33, count: nh)),
			capabilities: caps,
			source: .keyPackage(lifetime),
			extensions: [],
			placement: .keyPackage)
		let proof = Slim.KeyPackageMerkleProof(
			leafIndex: 0, treeSize: 1, path: [])
		let kpLeaf = try Slim.LeafNode(
			tbs: kpTBS,
			signatureRef: Slim.SignatureRef(Data(repeating: 0x44, count: nh)),
			proof: proof)

		let updateTBS = try Slim.LeafNodeTBS(
			encryptionKeyRef: Slim.HPKEPublicKeyRef(Data(repeating: 0x55, count: nh)),
			signatureKeyRef: Slim.SignaturePublicKeyRef(
				Data(repeating: 0x66, count: nh)),
			credentialRef: Slim.CredentialRef(Data(repeating: 0x77, count: nh)),
			capabilities: caps,
			source: .update,
			extensions: [],
			placement: .inGroup(
				groupID: Data([0xAA]), leafIndex: MLS.LeafIndex(value: 1)))
		let updateLeaf = try Slim.LeafNode(
			tbs: updateTBS,
			signatureRef: Slim.SignatureRef(Data(repeating: 0x88, count: nh)),
			proof: nil)

		let parent = MLS.TreeKEM.ParentNode<Slim.HPKEPublicKeyRef>(
			encryptionKey: Slim.HPKEPublicKeyRef(Data(repeating: 0x99, count: nh)),
			parentHash: Data(repeating: 0xAA, count: nh),
			unmergedLeaves: [MLS.LeafIndex(value: 1)])

		let nodes: [Slim.Node?] = [.leaf(kpLeaf), .parent(parent), .leaf(updateLeaf)]
		let encoded = try Slim.encodeRatchetTree(nodes)
		var reader = MLS.Reader(encoded)
		let body = Data(try reader.readOpaque())
		#expect(body.starts(with: Data([0x01, 0x01]) + (try kpLeaf.mlsEncoded())))
		let decoded = try Slim.decodeRatchetTree(encoded)
		#expect(decoded == nodes)
		#expect(try Slim.encodeRatchetTree(decoded) == encoded)
	}

	@Test("bytes after the node vector are rejected")
	func ratchetTreeRejectsTrailingBytes() throws {
		let encoded = try Slim.encodeRatchetTree([nil])
		#expect(throws: MLS.CodecError.trailingBytes(1)) {
			_ = try Slim.decodeRatchetTree(encoded + Data([0x00]))
		}
	}

	@Test("a node type other than leaf or parent is rejected")
	func ratchetTreeRejectsUnknownNodeType() throws {
		for badType: UInt8 in [0, 3] {
			let bytes = Data([0x02, 0x01, badType])
			#expect(throws: MLS.CodecError.unknownEnumValue(UInt64(badType))) {
				_ = try Slim.decodeRatchetTree(bytes)
			}
		}
	}

	@Test("a node vector past the largest legal tree is rejected")
	func ratchetTreeRejectsTooManyNodes() throws {
		let limit = (1 << 24) - 1
		var writer = MLS.Writer()
		try writer.writeOpaque([UInt8](repeating: 0, count: limit + 1))
		#expect(throws: MLS.CodecError.vectorElementLimitExceeded(limit: limit)) {
			_ = try Slim.decodeRatchetTree(writer.data)
		}
	}
}
