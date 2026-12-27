import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSVocabulary

extension MLS.Slim {
	/// -01 §7 `OuterSlimKeyPackage`: a KeyPackage's fields other than its
	/// LeafNode and signature, with the init key replaced by a reference.
	public struct OuterKeyPackage: Equatable, Sendable {
		public var version: MLS.ProtocolVersion
		public var cipherSuite: MLS.CipherSuite
		public var initKeyRef: HPKEPublicKeyRef
		public var extensions: [MLS.Extension]

		public init(
			version: MLS.ProtocolVersion, cipherSuite: MLS.CipherSuite,
			initKeyRef: HPKEPublicKeyRef, extensions: [MLS.Extension]
		) {
			self.version = version
			self.cipherSuite = cipherSuite
			self.initKeyRef = initKeyRef
			self.extensions = extensions
		}
	}

	/// -01 §7 `SlimKeyPackage`. It carries no signature of its own: the
	/// leaf's batch signature and Merkle proof authenticate the leaf, and the
	/// leaf's ``OuterKeyPackageHash`` component authenticates
	/// `outerKeyPackage`.
	public struct KeyPackage: Equatable, Sendable {
		public var outerKeyPackage: OuterKeyPackage
		public var leafNode: LeafNode

		public init(outerKeyPackage: OuterKeyPackage, leafNode: LeafNode) {
			self.outerKeyPackage = outerKeyPackage
			self.leafNode = leafNode
		}
	}

	/// -01 §4 `SlimKeyPackageRef`: identifies a SlimWelcome recipient. It is
	/// not a large-object reference and has no carrier entry.
	public typealias KeyPackageRef = Ref<KeyPackage>

	/// -01 §7.1 `SlimKeyPackageBatchTBS`, the content the batch signature
	/// covers under ``Draft01/SignatureLabel/keyPackageBatch``.
	/// Encode-only: it is never sent.
	public struct KeyPackageBatchTBS: Hashable, Sendable, MLSEncodable {
		public var version: MLS.ProtocolVersion
		public var cipherSuite: MLS.CipherSuite
		public var signatureKeyRef: SignaturePublicKeyRef
		public var treeSize: UInt32
		public var merkleRoot: Data

		public init(
			version: MLS.ProtocolVersion, cipherSuite: MLS.CipherSuite,
			signatureKeyRef: SignaturePublicKeyRef, treeSize: UInt32, merkleRoot: Data
		) {
			self.version = version
			self.cipherSuite = cipherSuite
			self.signatureKeyRef = signatureKeyRef
			self.treeSize = treeSize
			self.merkleRoot = merkleRoot
		}

		public func encode(to writer: inout MLS.Writer) throws {
			try writer.encode(version)
			try writer.encode(cipherSuite)
			try writer.encode(signatureKeyRef)
			writer.writeUInt32(treeSize)
			try writer.writeOpaque(merkleRoot)
		}
	}

	/// -01 §7.2 `OuterKeyPackageHash`, an `app_data_dictionary` component
	/// under ``Draft01/ComponentID/outerKeyPackageHash``.
	public struct OuterKeyPackageHash: Hashable, Sendable {
		public var value: Data

		public init(_ value: Data) {
			self.value = value
		}

		/// The suite hash of `Encode(outer)`, unlabelled, as -01 §7.2 gives
		/// it.
		public static func compute(
			for outer: OuterKeyPackage, using provider: any MLS.CipherSuiteProvider
		) throws -> OuterKeyPackageHash {
			try OuterKeyPackageHash(provider.hash(outer.mlsEncoded()))
		}
	}
}

extension MLS.Slim.LeafNodeTBS {
	/// `HashWithLabel("SlimKeyPackageLeaf", SlimLeafNodeTBS)`, the -01 §7.1
	/// Merkle leaf hash. Meaningful only for a `key_package` leaf, the only
	/// kind a batch holds.
	package func merkleLeafHash(using provider: any MLS.CipherSuiteProvider) throws -> Data {
		try MLS.Slim.Draft01.hashWithLabel(
			provider, label: MLS.Slim.Draft01.MerkleLabel.leaf, value: mlsEncoded())
	}
}

extension MLS.Slim.OuterKeyPackage: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encode(version)
		try writer.encode(cipherSuite)
		try writer.encode(initKeyRef)
		try writer.encodeExtensionList(extensions)
	}

	public init(from reader: inout MLS.Reader) throws {
		version = try reader.decode()
		cipherSuite = try reader.decode()
		initKeyRef = try reader.decode()
		extensions = try reader.decodeExtensionList()
	}
}

extension MLS.Slim.KeyPackage: MLS.Slim.Referenceable {
	public static var referenceKind: MLS.Slim.ReferenceKind { .keyPackage }

	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encode(outerKeyPackage)
		try writer.encode(leafNode)
	}

	public init(from reader: inout MLS.Reader) throws {
		outerKeyPackage = try reader.decode()
		leafNode = try reader.decode()
	}
}

extension MLS.Slim.OuterKeyPackageHash: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.writeOpaque(value)
	}

	public init(from reader: inout MLS.Reader) throws {
		value = Data(try reader.readOpaque())
	}
}

let appDataDictionaryType = MLS.ExtensionType(
	rawValue: MLS.Extensions.AppDataDictionary.extensionType)
