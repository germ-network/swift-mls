import Foundation
import MLSCodec
import MLSCrypto
import MLSVocabulary

extension MLS.Slim {
	/// The six reference types of -01 §4 Table 1. A reference's kind fixes
	/// its RefHash label, and is the first element of the resolver's cache
	/// key (-01 §15: "(reference type, ciphersuite hash function, reference
	/// value)").
	public enum ReferenceKind: Sendable, Hashable, CaseIterable {
		case hpkePublicKey
		case signaturePublicKey
		case credential
		case hpkeCiphertext
		case signature
		/// SlimKeyPackageRef — an identifier, "not a large-object reference
		/// and has no corresponding LargeObjectCarrier entry" (-01 §4).
		case keyPackage

		/// The kind's -01 §4 Table 1 RefHash label.
		public var label: String {
			switch self {
			case .hpkePublicKey: Draft01.RefHashLabel.hpkePublicKey
			case .signaturePublicKey: Draft01.RefHashLabel.signaturePublicKey
			case .credential: Draft01.RefHashLabel.credential
			case .hpkeCiphertext: Draft01.RefHashLabel.hpkeCiphertext
			case .signature: Draft01.RefHashLabel.signature
			case .keyPackage: Draft01.RefHashLabel.keyPackage
			}
		}
	}

	/// An object a SlimMLS reference can name.
	///
	/// The RefHash value input is the object's TLS encoding, `mlsEncoded()`,
	/// for every kind. -01 §4 says only "Inputs are TLS-encoded per
	/// {{!RFC9420}}"; for the `opaque<V>` objects (HPKEPublicKey,
	/// SignaturePublicKey, Signature) this package reads that as the encoding
	/// *including* the `opaque<V>` length prefix, as RFC 9420 §5.2 hashes "the
	/// encoded KeyPackage". That reading is this package's, not the draft's,
	/// and is pinned by a known-answer test.
	public protocol Referenceable: MLSCodable, Sendable {
		static var referenceKind: ReferenceKind { get }
	}

	/// A SlimMLS reference: `opaque<V>` holding `RefHash(label,
	/// Encode(object))` under the relevant ciphersuite's hash (-01 §4: "Each
	/// reference is `opaque<V>` where `V` is the output length of the
	/// ciphersuite hash function"). This is the wire form; decoding accepts
	/// any length, and a length other than the suite's `Nh` is reported by
	/// the resolver as invalid rather than rejected by the codec, since the
	/// codec does not know the suite.
	public struct Ref<Object: Referenceable>: Hashable, Sendable {
		public var value: Data

		public init(_ value: Data) {
			self.value = value
		}

		/// `RefHash(Object.referenceKind.label, Encode(object))` under
		/// `provider`'s hash.
		public static func compute(
			for object: Object, using provider: any MLS.CipherSuiteProvider
		) throws -> Ref {
			try Ref(
				MLS.refHash(
					provider, label: Object.referenceKind.label,
					value: try object.mlsEncoded()))
		}
	}

	public typealias HPKEPublicKeyRef = Ref<MLS.HpkePublicKey>
	public typealias SignaturePublicKeyRef = Ref<MLS.SignaturePublicKey>
	public typealias CredentialRef = Ref<MLS.Credential>
	public typealias HPKECiphertextRef = Ref<MLS.HpkeCiphertext>
	public typealias SignatureRef = Ref<Signature>
}

extension MLS.Slim.Ref: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.writeOpaque(value)
	}

	public init(from reader: inout MLS.Reader) throws {
		value = Data(try reader.readOpaque())
	}
}

extension MLS.HpkePublicKey: MLS.Slim.Referenceable {
	public static var referenceKind: MLS.Slim.ReferenceKind { .hpkePublicKey }
}

extension MLS.SignaturePublicKey: MLS.Slim.Referenceable {
	public static var referenceKind: MLS.Slim.ReferenceKind { .signaturePublicKey }
}

extension MLS.HpkeCiphertext: MLS.Slim.Referenceable {
	public static var referenceKind: MLS.Slim.ReferenceKind { .hpkeCiphertext }
}

extension MLS.Credential: MLS.Slim.Referenceable {
	public static var referenceKind: MLS.Slim.ReferenceKind { .credential }
}
