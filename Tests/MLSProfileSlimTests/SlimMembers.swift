import Crypto
import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSProfileSlim
import MLSTreeMath
import MLSVocabulary
import Testing

/// Real keys, signed leaves and hand-built KeyPackage batches. The batch
/// builder assembles batches without `KeyPackage.makeBatch`, so the
/// creation and validation tests do not vouch for each other.
extension Fixture {
	static let appDataDictionaryType = MLS.ExtensionType(
		rawValue: MLS.Extensions.AppDataDictionary.extensionType)

	/// A signing identity under one cipher suite, with a basic credential.
	struct Signer {
		let suite: MLS.CipherSuite
		let provider: any MLS.CipherSuiteProvider
		let secretKey: MLS.SignatureSecretKey
		let publicKey: MLS.SignaturePublicKey
		let credential: MLS.Credential

		init(_ suite: MLS.CipherSuite, identity: String = "alice") throws {
			self.suite = suite
			provider = try Fixture.provider(suite)
			credential = .basic(identity: Data(identity.utf8))
			switch suite.id {
			case 0x0007:
				let key = P384.Signing.PrivateKey()
				secretKey = try MLS.SignatureSecretKey(key.rawRepresentation)
				publicKey = MLS.SignaturePublicKey(key.publicKey.x963Representation)
			case 0x0005:
				let key = P521.Signing.PrivateKey()
				secretKey = try MLS.SignatureSecretKey(key.rawRepresentation)
				publicKey = MLS.SignaturePublicKey(key.publicKey.x963Representation)
			case 0x0001:
				let key = Curve25519.Signing.PrivateKey()
				secretKey = try MLS.SignatureSecretKey(key.rawRepresentation)
				publicKey = MLS.SignaturePublicKey(key.publicKey.rawRepresentation)
			case 0x0021:
				guard
					#available(macOS 26, iOS 26, tvOS 26, watchOS 26,
					visionOS 26,
					*)
				else { preconditionFailure("suite 0x0021 is unavailable") }
				let key = try MLDSA65.PrivateKey()
				secretKey = try MLS.SignatureSecretKey(key.seedRepresentation)
				publicKey = MLS.SignaturePublicKey(key.publicKey.rawRepresentation)
			default:
				preconditionFailure(
					"no signature key generator for suite \(suite.id)")
			}
		}

		/// The same keys under another credential.
		func with(credential: MLS.Credential) -> Signer {
			Signer(
				suite: suite, provider: provider, secretKey: secretKey,
				publicKey: publicKey,
				credential: credential)
		}

		private init(
			suite: MLS.CipherSuite, provider: any MLS.CipherSuiteProvider,
			secretKey: MLS.SignatureSecretKey, publicKey: MLS.SignaturePublicKey,
			credential: MLS.Credential
		) {
			self.suite = suite
			self.provider = provider
			self.secretKey = secretKey
			self.publicKey = publicKey
			self.credential = credential
		}

		var signatureKeyRef: MLS.Slim.SignaturePublicKeyRef {
			get throws { try .compute(for: publicKey, using: provider) }
		}

		var credentialRef: MLS.Slim.CredentialRef {
			get throws { try .compute(for: credential, using: provider) }
		}

		var signingClosure: MLS.SigningClosure {
			let provider = provider
			let secretKey = secretKey
			return { request in
				try provider.sign(
					privateKey: secretKey, content: request.signContent)
			}
		}

		func sign(label: String, content: Data) throws -> Data {
			try MLS.signWithLabel(
				provider, privateKey: secretKey, label: label, content: content)
		}

		func hpkePublicKey() throws -> MLS.HpkePublicKey {
			try provider.hpkeGenerateKeyPair().1
		}
	}

	static func capabilities(
		_ suite: MLS.CipherSuite, extensions: [MLS.ExtensionType] = [appDataDictionaryType],
		proposals: [MLS.ProposalType] = [],
		credentials: [MLS.CredentialType] = [.init(.basic)]
	) -> MLS.Capabilities {
		MLS.Capabilities(
			versions: [.mls10], cipherSuites: [suite], extensions: extensions,
			proposals: proposals, credentials: credentials)
	}

	/// An `app_data_dictionary` extension from raw entries, so a repeated or
	/// unsorted component is expressible.
	static func appDataExtension(_ entries: [(id: UInt16, data: Data)]) throws
		-> MLS.Extension
	{
		var inner = MLS.Writer()
		for entry in entries {
			MLS.Extensions.ComponentID(entry.id).encode(
				to: &inner, width: MLS.Extensions.ComponentID.componentIDWireWidth)
			try inner.writeOpaque(entry.data)
		}
		var outer = MLS.Writer()
		try outer.writeOpaque(inner.bytes)
		return MLS.Extension(type: appDataDictionaryType, data: outer.data)
	}

	static func outerHashEntry(
		for outer: MLS.Slim.OuterKeyPackage, using provider: any MLS.CipherSuiteProvider
	) throws -> (id: UInt16, data: Data) {
		let hash = try MLS.Slim.OuterKeyPackageHash.compute(for: outer, using: provider)
		return (
			MLS.Slim.Draft01.ComponentID.outerKeyPackageHash.rawValue,
			try hash.mlsEncoded()
		)
	}

	/// A resolver holding every `carriers` entry under `provider`'s suite.
	static func resolver(
		_ carriers: MLS.Slim.LargeObjectCarrier...,
		using provider: any MLS.CipherSuiteProvider
	) throws -> MLS.Slim.LargeObjectResolver {
		var resolver = MLS.Slim.LargeObjectResolver()
		for carrier in carriers { try resolver.add(carrier, using: provider) }
		return resolver
	}

	/// A leaf signed for `update` or `commit` at `placement`, with the
	/// objects it references.
	static func signedLeaf(
		_ signer: Signer, source: MLS.LeafNodeSource = .update,
		placement: MLS.Slim.LeafNode.Placement,
		encryptionKey: MLS.HpkePublicKey? = nil,
		capabilities: MLS.Capabilities? = nil, extensions: [MLS.Extension] = [],
		signingWith signingSigner: Signer? = nil
	) throws -> (leaf: MLS.Slim.LeafNode, objects: MLS.Slim.LargeObjectCarrier) {
		let provider = signer.provider
		let key = try encryptionKey ?? signer.hpkePublicKey()
		let tbs = try MLS.Slim.LeafNodeTBS(
			encryptionKeyRef: .compute(for: key, using: provider),
			signatureKeyRef: signer.signatureKeyRef,
			credentialRef: signer.credentialRef,
			capabilities: capabilities ?? Fixture.capabilities(signer.suite),
			source: source, extensions: extensions, placement: placement)
		let signature = MLS.Slim.Signature(
			try (signingSigner ?? signer).sign(
				label: "LeafNodeTBS", content: tbs.mlsEncoded()))
		let leaf = try MLS.Slim.LeafNode(
			tbs: tbs, signatureRef: .compute(for: signature, using: provider),
			proof: nil)
		return (
			leaf,
			MLS.Slim.LargeObjectCarrier(
				hpkePublicKeys: [key], signaturePublicKeys: [signer.publicKey],
				credentials: [signer.credential], signatures: [signature])
		)
	}

	/// One package's fields in a hand-built batch.
	struct BatchEntry {
		var initKey: MLS.HpkePublicKey
		var encryptionKey: MLS.HpkePublicKey
		var lifetime = MLS.Lifetime(notBefore: 0, notAfter: .max)
		var capabilities: MLS.Capabilities
		var outerExtensions: [MLS.Extension] = []
		/// The leaf's extensions, given the outer package they sit beside.
		/// The default is a single dictionary holding the correct outer hash.
		var leafExtensions: LeafExtensions = { outer, provider in
			[
				try Fixture.appDataExtension([
					Fixture.outerHashEntry(for: outer, using: provider)
				])
			]
		}
	}

	typealias LeafExtensions =
		(MLS.Slim.OuterKeyPackage, any MLS.CipherSuiteProvider) throws -> [MLS.Extension]

	/// A batch built without `makeBatch`: the packages, the one carrier that
	/// holds everything they reference, and the pieces a test tampers with.
	struct HandBatch {
		let signer: Signer
		var keyPackages: [MLS.Slim.KeyPackage]
		let carrier: MLS.Slim.LargeObjectCarrier
		let batchSignature: MLS.Slim.Signature
		let merkleRoot: Data
		let initKeys: [MLS.HpkePublicKey]
		let encryptionKeys: [MLS.HpkePublicKey]

		var provider: any MLS.CipherSuiteProvider { signer.provider }

		func resolver() throws -> MLS.Slim.LargeObjectResolver {
			try Fixture.resolver(carrier, using: provider)
		}

		func resolved(at index: Int = 0) throws -> MLS.Slim.ResolvedKeyPackage {
			try MLS.Slim.ResolvedKeyPackage(
				resolving: keyPackages[index], from: resolver(), using: provider)
		}
	}

	static func entry(_ signer: Signer) throws -> BatchEntry {
		BatchEntry(
			initKey: try signer.hpkePublicKey(),
			encryptionKey: try signer.hpkePublicKey(),
			capabilities: capabilities(signer.suite))
	}

	/// Builds and signs a batch of `entries`, with `version` and
	/// `cipherSuite` in the batch TBS and each outer package. A tampering
	/// test varies those and signs with `signingWith`.
	static func handBatch(
		_ signer: Signer, entries: [BatchEntry]? = nil, count: Int = 1,
		version: MLS.ProtocolVersion = .mls10, cipherSuite: MLS.CipherSuite? = nil,
		signingWith signingSigner: Signer? = nil
	) throws -> HandBatch {
		let provider = signer.provider
		let suite = cipherSuite ?? signer.suite
		let entries = try entries ?? (0..<count).map { _ in try entry(signer) }
		var outers: [MLS.Slim.OuterKeyPackage] = []
		var tbs: [MLS.Slim.LeafNodeTBS] = []
		for entry in entries {
			let outer = MLS.Slim.OuterKeyPackage(
				version: version, cipherSuite: suite,
				initKeyRef: try .compute(for: entry.initKey, using: provider),
				extensions: entry.outerExtensions)
			outers.append(outer)
			tbs.append(
				try MLS.Slim.LeafNodeTBS(
					encryptionKeyRef: .compute(
						for: entry.encryptionKey, using: provider),
					signatureKeyRef: signer.signatureKeyRef,
					credentialRef: signer.credentialRef,
					capabilities: entry.capabilities,
					source: .keyPackage(entry.lifetime),
					extensions: try entry.leafExtensions(outer, provider),
					placement: .keyPackage))
		}
		let leafHashes = try tbs.map { try $0.merkleLeafHash(using: provider) }
		let root = try MLS.Slim.KeyPackageMerkle.root(over: leafHashes, using: provider)
		let batchTBS = MLS.Slim.KeyPackageBatchTBS(
			version: version, cipherSuite: suite,
			signatureKeyRef: try signer.signatureKeyRef,
			treeSize: UInt32(entries.count), merkleRoot: root)
		let signature = MLS.Slim.Signature(
			try (signingSigner ?? signer).sign(
				label: MLS.Slim.Draft01.SignatureLabel.keyPackageBatch,
				content: batchTBS.mlsEncoded()))
		let signatureRef = try MLS.Slim.SignatureRef.compute(
			for: signature, using: provider)
		var keyPackages: [MLS.Slim.KeyPackage] = []
		for (index, entry) in tbs.enumerated() {
			let proof = try MLS.Slim.KeyPackageMerkle.proof(
				forLeafAt: UInt32(index), in: leafHashes, using: provider)
			keyPackages.append(
				MLS.Slim.KeyPackage(
					outerKeyPackage: outers[index],
					leafNode: try MLS.Slim.LeafNode(
						tbs: entry, signatureRef: signatureRef, proof: proof
					)))
		}
		return HandBatch(
			signer: signer, keyPackages: keyPackages,
			carrier: MLS.Slim.LargeObjectCarrier(
				hpkePublicKeys: entries.flatMap { [$0.initKey, $0.encryptionKey] },
				signaturePublicKeys: [signer.publicKey],
				credentials: [signer.credential],
				signatures: [signature]),
			batchSignature: signature, merkleRoot: root,
			initKeys: entries.map(\.initKey),
			encryptionKeys: entries.map(\.encryptionKey))
	}
}

extension MLS.Slim.LeafNode {
	/// This `key_package` leaf with another signature reference or proof.
	func replacing(
		signatureRef: MLS.Slim.SignatureRef? = nil,
		proof: MLS.Slim.KeyPackageMerkleProof?? = nil
	) throws -> MLS.Slim.LeafNode {
		try MLS.Slim.LeafNode(
			tbs: toBeSigned(placement: .keyPackage),
			signatureRef: signatureRef ?? self.signatureRef,
			proof: proof ?? self.proof)
	}
}

/// A mutex around a value, so a `@Sendable` closure can record into it.
final class Locked<Value: Sendable>: @unchecked Sendable {
	private let lock = NSLock()
	private var value: Value

	init(_ value: Value) { self.value = value }

	func withLock<Result>(_ body: (inout Value) -> Result) -> Result {
		lock.lock()
		defer { lock.unlock() }
		return body(&value)
	}
}

/// `#expect(throws:)` needs an `Equatable` error, which `MLS.CryptoError` is not.
func expectSignatureFailure(
	sourceLocation: SourceLocation = #_sourceLocation, _ body: () throws -> Void
) {
	do {
		try body()
		Issue.record(
			"expected signatureVerificationFailed, nothing thrown",
			sourceLocation: sourceLocation)
	} catch MLS.CryptoError.signatureVerificationFailed {
	} catch {
		Issue.record(
			"expected signatureVerificationFailed, got \(error)",
			sourceLocation: sourceLocation)
	}
}
