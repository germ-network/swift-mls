import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSKeySchedule
import MLSTreeMath

extension MLS.RFC9420 {

	/// RFC 9420 §12.1's seven proposal bodies. `Proposal`'s own encoding
	/// writes the `ProposalType` tag then the body directly — no extra
	/// opaque wrapping, so an unrecognized proposal type is not skippable
	/// purely from the wire (same caveat as `Credential`). This enum has
	/// no `.other` fallback case: mls-rs's own `CustomProposal` convention
	/// decodes an unrecognized type's body by *assuming* it's `opaque<V>`
	/// — a peer choice, not something the wire format guarantees, and one
	/// that would silently mis-decode a foreign proposal type whose body
	/// isn't shaped that way. We don't inherit that assumption: an
	/// unrecognized proposal type is a hard decode error here instead.
	public enum Proposal: Sendable, Equatable {
		case add(KeyPackage)
		case update(LeafNode)
		case remove(MLS.LeafIndex)
		case preSharedKey(PreSharedKeyIdentifier)
		case reInit(ReInitProposal)
		case externalInit(ExternalInitProposal)
		case groupContextExtensions([Extension])
		/// draft-ietf-mls-extensions-09 §4.7's `AppDataUpdate` (§7.2.1 code point
		/// 0x0008). The body type is known, so — like every other arm — it decodes
		/// as a typed struct, never an opaque body: the reject-unknown-proposal-type
		/// stance is unchanged. The profile carries and surfaces the envelope (as a
		/// `CommitEffect`); the deferred §4.7 `app_data_dictionary` mutation is not
		/// implemented here.
		case appDataUpdate(MLS.Extensions.AppDataUpdate)
		/// A proposal of a **non-default** type (RFC 9420 §12.2's term — anything
		/// outside the seven above) whose body this library does not type, carried
		/// as `type ‖ opaque<V>(body)`. The `opaque<V>` wrapper is not something
		/// §12.1's `Proposal` struct prescribes (see the comment above on the tag
		/// + bare body); it is the convention peers use to carry a type they don't
		/// share a body definition for, and the library only writes or reads it
		/// on request: emit by constructing this case, accept by naming the type
		/// in `MLS.RFC9420.customProposalTypes` for the receive scope. The body is
		/// surfaced as `CommitEffect.customProposal` and never interpreted. A
		/// default type here is refused at `committing`
		/// (`customProposalUsesDefaultType`).
		case custom(type: ProposalType, body: Data)
	}

	/// `struct { ProposalOrRefType type; select (ProposalOrRef.type) {
	/// case proposal: Proposal proposal; case reference: ProposalRef
	/// reference; }; } ProposalOrRef;`, where `ProposalOrRefType` is
	/// `enum { reserved(0), proposal(1), reference(2), (255) }` — hence
	/// the hardcoded tag values 1/2 below.
	public enum ProposalOrRef: Sendable, Equatable {
		case proposal(Proposal)
		case reference(MLS.HashReference)
	}
}

extension MLS.RFC9420.Proposal {
	var type: MLS.RFC9420.ProposalType {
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

extension MLS.RFC9420.Proposal: MLSEncodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encode(type)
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
		// `type ‖ opaque<V>(body)`; the tag was written above.
		case .custom(_, let body): try writer.writeOpaque(body)
		}
	}
}

extension MLS.RFC9420.Proposal: MLSDecodable {
	public init(from reader: inout MLS.Reader) throws {
		let type = try MLS.RFC9420.ProposalType(from: &reader)
		// The opt-in `.custom` path first, so a wrapped body at a typed code point
		// (0x0008 under the ambient) lands here and re-encodes byte-for-byte —
		// the transcript hash is recomputed from a RE-ENCODE of the decoded
		// content. A default type never takes this path even if named.
		if !MLS.defaultProposalTypes.contains(type),
			MLS.RFC9420.customProposalTypes.contains(type)
		{
			self = .custom(type: type, body: Data(try reader.readOpaque()))
			return
		}
		switch type {
		case .known(.add): self = .add(try MLS.RFC9420.KeyPackage(from: &reader))
		case .known(.update): self = .update(try MLS.RFC9420.LeafNode(from: &reader))
		case .known(.remove): self = .remove(try MLS.LeafIndex(from: &reader))
		case .known(.preSharedKey):
			self = .preSharedKey(try MLS.RFC9420.PreSharedKeyIdentifier(from: &reader))
		case .known(.reInit): self = .reInit(try MLS.RFC9420.ReInitProposal(from: &reader))
		case .known(.externalInit):
			self = .externalInit(try MLS.RFC9420.ExternalInitProposal(from: &reader))
		case .known(.groupContextExtensions):
			self = .groupContextExtensions(try reader.decodeExtensionList())
		case .known(.appDataUpdate):
			self = .appDataUpdate(try MLS.Extensions.AppDataUpdate(from: &reader))
		case .unknown(let raw): throw MLS.RFC9420.WireError.unknownProposalType(raw)
		}
	}
}

extension MLS.RFC9420.ProposalOrRef: MLSEncodable {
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
}

extension MLS.RFC9420.ProposalOrRef: MLSDecodable {
	public init(from reader: inout MLS.Reader) throws {
		switch try reader.readUInt8() {
		case 1: self = .proposal(try MLS.RFC9420.Proposal(from: &reader))
		case 2: self = .reference(try MLS.HashReference(from: &reader))
		case let other: throw MLS.RFC9420.WireError.unknownProposalOrRefType(other)
		}
	}
}
