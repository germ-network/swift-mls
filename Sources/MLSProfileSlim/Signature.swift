import Foundation
import MLSCodec

extension MLS.Slim {
	/// `opaque Signature<V>;` — -01 uses a `Signature` type (§4
	/// `SignatureOrRef`, §6.1 `LargeObjectCarrier`) that RFC 9420 never
	/// defines; RFC 9420 carries signatures as `opaque signature<V>` fields.
	/// Reading it as `opaque<V>` is this package's choice, not the draft's.
	public struct Signature: Hashable, Sendable {
		public var data: Data

		public init(_ data: Data) {
			self.data = data
		}
	}

	/// -01 §4:
	/// ```
	/// enum { reserved(0), signature(1), signature_ref(2), (255) } SignatureOrRefType;
	/// ```
	/// `MLSClosedEnum` because it is a `select` discriminant in a struct with
	/// no outer length: an unknown arm's layout is undefined, so there is
	/// nothing to skip to. `reserved(0)` is dropped, so 0 and any value ≥ 3
	/// reject as `CodecError.unknownEnumValue`.
	public enum SignatureOrRefType: UInt8, MLSClosedEnum {
		case signature = 1
		case signatureRef = 2
	}

	/// -01 §4:
	/// ```
	/// struct {
	///   SignatureOrRefType signature_type;
	///   select (SignatureOrRef.signature_type) {
	///     case signature:     Signature signature;
	///     case signature_ref: SignatureRef signature_ref;
	///   };
	/// } SignatureOrRef;
	/// ```
	/// A wire codec only. The variant a field may use is "constrained by the
	/// wire envelope that carries the structure" (-01 §4, e.g. §9.2), so that
	/// check belongs to the structure holding the field; this type decodes
	/// either variant.
	public enum SignatureOrRef: Hashable, Sendable {
		case signature(Signature)
		case signatureRef(SignatureRef)

		public var signatureType: SignatureOrRefType {
			switch self {
			case .signature: .signature
			case .signatureRef: .signatureRef
			}
		}
	}
}

extension MLS.Slim.Signature: MLS.Slim.Referenceable {
	public static var referenceKind: MLS.Slim.ReferenceKind { .signature }

	public func encode(to writer: inout MLS.Writer) throws {
		try writer.writeOpaque(data)
	}

	public init(from reader: inout MLS.Reader) throws {
		data = Data(try reader.readOpaque())
	}
}

extension MLS.Slim.SignatureOrRef: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encode(signatureType)
		switch self {
		case .signature(let signature): try writer.encode(signature)
		case .signatureRef(let ref): try writer.encode(ref)
		}
	}

	public init(from reader: inout MLS.Reader) throws {
		switch try MLS.Slim.SignatureOrRefType(from: &reader) {
		case .signature: self = .signature(try reader.decode())
		case .signatureRef: self = .signatureRef(try reader.decode())
		}
	}
}
