import Foundation
import MLSCodec
import MLSExtensions
import MLSFraming
import MLSTreeMath
import MLSVocabulary

extension MLS.Slim {
	/// -01 §9.2's `SlimProposal`: RFC 9420's `Proposal` with Add carrying a
	/// ``KeyPackage`` and Update a ``LeafNode``; "Other proposal variants are
	/// unchanged". A proposal type with no typed arm, other than 0, decodes
	/// as ``custom(type:body:)``.
	public enum Proposal: Sendable, Equatable {
		case add(KeyPackage)
		case update(LeafNode)
		case remove(MLS.LeafIndex)
		case preSharedKey(MLS.PreSharedKeyIdentifier)
		case reInit(MLS.ReInitProposal)
		case externalInit(MLS.ExternalInitProposal)
		case groupContextExtensions([MLS.Extension])
		/// draft-ietf-mls-extensions-09 §4.7's `AppDataUpdate` (0x0008).
		case appDataUpdate(MLS.Extensions.AppDataUpdate)
		/// A proposal type this package has no typed arm for, encoded as
		/// `type || opaque body<V>`. -01 and RFC 9420 §12.1 prescribe no body
		/// framing for such types; the `opaque<V>` wrapper is this package's
		/// reading, not the draft's. A type
		/// with a typed arm or type 0 is not a custom type and fails to encode.
		/// The group's classifier decides whether a custom type edits the tree.
		case custom(type: MLS.ProposalType, body: Data)

		public var proposalType: MLS.ProposalType {
			switch self {
			case .add: .init(.add)
			case .update: .init(.update)
			case .remove: .init(.remove)
			case .preSharedKey: .init(.preSharedKey)
			case .reInit: .init(.reInit)
			case .externalInit: .init(.externalInit)
			case .groupContextExtensions: .init(.groupContextExtensions)
			case .appDataUpdate: .init(.appDataUpdate)
			case .custom(let type, _): type
			}
		}
	}

	/// RFC 9420 §12.4's `ProposalOrRef` over ``Proposal`` (-01 §9). The
	/// reference is RFC 9420's `ProposalRef`; see
	/// ``AuthenticatedContent/proposalRef(_:)`` for what it hashes.
	public enum ProposalOrRef: Sendable, Equatable {
		case proposal(Proposal)
		case reference(MLS.HashReference)
	}
}

extension MLS.Slim.Proposal: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		if case .custom(let type, _) = self {
			let raw = type.rawValue
			guard raw != 0, MLS.KnownProposalType(rawValue: raw) == nil else {
				throw MLS.WireError.unknownProposalType(raw)
			}
		}
		try writer.encode(proposalType)
		switch self {
		case .add(let keyPackage): try writer.encode(keyPackage)
		case .update(let leafNode): try writer.encode(leafNode)
		case .remove(let leafIndex): try writer.encode(leafIndex)
		case .preSharedKey(let psk): try writer.encode(psk)
		case .reInit(let reInit): try writer.encode(reInit)
		case .externalInit(let externalInit): try writer.encode(externalInit)
		case .groupContextExtensions(let extensions):
			try writer.encodeExtensionList(extensions)
		case .appDataUpdate(let update): try writer.encode(update)
		case .custom(_, let body): try writer.writeOpaque(body)
		}
	}

	public init(from reader: inout MLS.Reader) throws {
		switch try MLS.ProposalType(from: &reader) {
		case .known(.add): self = .add(try reader.decode())
		case .known(.update): self = .update(try reader.decode())
		case .known(.remove): self = .remove(try reader.decode())
		case .known(.preSharedKey): self = .preSharedKey(try reader.decode())
		case .known(.reInit): self = .reInit(try reader.decode())
		case .known(.externalInit): self = .externalInit(try reader.decode())
		case .known(.groupContextExtensions):
			self = .groupContextExtensions(try reader.decodeExtensionList())
		case .known(.appDataUpdate): self = .appDataUpdate(try reader.decode())
		case .unknown(0): throw MLS.WireError.unknownProposalType(0)
		case let type: self = .custom(type: type, body: Data(try reader.readOpaque()))
		}
	}
}

extension MLS.Slim.ProposalOrRef: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		switch self {
		case .proposal(let proposal):
			writer.writeUInt8(1)
			try writer.encode(proposal)
		case .reference(let ref):
			writer.writeUInt8(2)
			try writer.encode(ref)
		}
	}

	public init(from reader: inout MLS.Reader) throws {
		switch try reader.readUInt8() {
		case 1: self = .proposal(try reader.decode())
		case 2: self = .reference(try reader.decode())
		case let other: throw MLS.WireError.unknownProposalOrRefType(other)
		}
	}
}
