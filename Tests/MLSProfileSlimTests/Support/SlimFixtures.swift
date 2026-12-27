import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSProfileSlim
import MLSTreeMath
import MLSVocabulary

extension Fixture {
	typealias Slim = MLS.Slim

	/// A QUIC-style `<V>` length prefix, for lengths below 2^14.
	static func varintPrefix(_ count: Int) -> [UInt8] {
		count < 0x40 ? [UInt8(count)] : [0x40 | UInt8(count >> 8), UInt8(count & 0xFF)]
	}

	static func groupInfo(signature: Slim.SignatureOrRef) -> Slim.GroupInfo {
		Slim.GroupInfo(
			groupContext: MLS.GroupContext(
				version: .mls10,
				cipherSuite: .init(id: 0x0001),
				groupID: Data([0xAA]),
				epoch: 1,
				treeHash: Data([0x11, 0x22]),
				confirmedTranscriptHash: Data([0x33, 0x44]),
				extensions: [Slim.slimMLSExtension]),
			extensions: [],
			confirmationTag: MLS.ConfirmationTag(Data([0x55, 0x66])),
			signer: MLS.LeafIndex(value: 0),
			signature: signature)
	}

	static let clearGroupInfo = groupInfo(
		signature: .signatureRef(Slim.SignatureRef(Data([0x77, 0x88]))))

	static let inlineGroupInfo = groupInfo(
		signature: .signature(Slim.Signature(Data([0x99, 0xAA]))))

	static let clearGroupInfoBytes = Data([
		0x00, 0x01, 0x00, 0x01, 0x01, 0xAA,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
		0x02, 0x11, 0x22, 0x02, 0x33, 0x44,
		0x03, 0x00, 0x0C, 0x00,
		0x00,
		0x02, 0x55, 0x66,
		0x00, 0x00, 0x00, 0x00,
		0x02, 0x02, 0x77, 0x88,
	])

	static func leaf(
		source: MLS.LeafNodeSource, placement: Slim.LeafNode.Placement, nh: Int,
		suite: MLS.CipherSuite, proof: Slim.KeyPackageMerkleProof?
	) throws -> Slim.LeafNode {
		let caps = MLS.Capabilities(
			versions: [.mls10], cipherSuites: [suite],
			extensions: [], proposals: [], credentials: [.init(.basic)])
		let tbs = try Slim.LeafNodeTBS(
			encryptionKeyRef: Slim.HPKEPublicKeyRef(Data(repeating: 0x11, count: nh)),
			signatureKeyRef: Slim.SignaturePublicKeyRef(
				Data(repeating: 0x22, count: nh)),
			credentialRef: Slim.CredentialRef(Data(repeating: 0x33, count: nh)),
			capabilities: caps,
			source: source,
			extensions: [],
			placement: placement)
		return try Slim.LeafNode(
			tbs: tbs,
			signatureRef: Slim.SignatureRef(Data(repeating: 0x44, count: nh)),
			proof: proof)
	}

	static func keyPackage(suite: MLS.CipherSuite, nh: Int) throws
		-> Slim.KeyPackage
	{
		let leaf = try leaf(
			source: .keyPackage(MLS.Lifetime(notBefore: 10, notAfter: 20)),
			placement: .keyPackage, nh: nh, suite: suite,
			proof: Slim.KeyPackageMerkleProof(leafIndex: 0, treeSize: 1, path: []))
		let outer = Slim.OuterKeyPackage(
			version: .mls10,
			cipherSuite: suite,
			initKeyRef: Slim.HPKEPublicKeyRef(Data(repeating: 0xAA, count: nh)),
			extensions: [])
		return Slim.KeyPackage(outerKeyPackage: outer, leafNode: leaf)
	}
}
