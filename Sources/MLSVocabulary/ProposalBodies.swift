import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming

extension MLS {
	/// `enum { reserved(0), external(1), resumption(2), (255) } PSKType;` —
	/// draft-ietf-mls-extensions-08 §4.5 adds `application(3)` for the PSKs a
	/// Safe Extensions component derives (an Exporter Tree leaf → `psk_id`/`psk`).
	public enum PSKType: UInt8, MLSClosedEnum {
		case external = 1
		case resumption = 2
		case application = 3
	}

	/// `enum { reserved(0), application(1), reinit(2), branch(3), (255) }
	/// ResumptionPSKUsage;`
	public enum ResumptionPSKUsage: UInt8, MLSClosedEnum {
		case application = 1
		case reinit = 2
		case branch = 3
	}

	/// RFC 9420 has no separate `ResumptionPSK` struct — §8.4 inlines these
	/// three fields directly in `PreSharedKeyID`'s `resumption` select arm
	/// (`ResumptionPSKUsage usage; opaque psk_group_id<V>; uint64
	/// psk_epoch;`). Grouped into a type here purely for a nameable Swift
	/// case payload; the wire bytes are identical either way.
	public struct ResumptionPSK: Sendable, Equatable, MLSCodable {
		public var usage: ResumptionPSKUsage
		public var groupID: Data
		public var epoch: UInt64

		public init(usage: ResumptionPSKUsage, groupID: Data, epoch: UInt64) {
			self.usage = usage
			self.groupID = groupID
			self.epoch = epoch
		}

		public func encode(to writer: inout MLS.Writer) throws {
			try writer.encode(usage)
			try writer.writeOpaque(groupID)
			writer.writeUInt64(epoch)
		}

		public init(from reader: inout MLS.Reader) throws {
			usage = try ResumptionPSKUsage(from: &reader)
			groupID = Data(try reader.readOpaque())
			epoch = try reader.readUInt64()
		}
	}

	/// `struct { PSKType psktype; select (PreSharedKeyID.psktype) { case
	/// external: opaque psk_id<V>; case resumption: ResumptionPSKUsage
	/// usage; opaque psk_group_id<V>; uint64 psk_epoch; }; opaque
	/// psk_nonce<V>; } PreSharedKeyID;` — `psk_nonce` is a sibling of
	/// `psktype`, appended after the select resolves, not nested inside
	/// either arm.
	public enum PreSharedKeyIdentifier: Sendable, Equatable {
		case external(pskID: Data, nonce: Data)
		case resumption(ResumptionPSK, nonce: Data)
		/// draft-ietf-mls-extensions §4.5's application PSK: the `application` select
		/// arm is `ComponentID component_id; opaque psk_id<V>;`, so on the wire this
		/// is `component_id` (draft-09's `uint16` by default; a `uint32` under a
		/// `.uint32` `ComponentID.componentIDWireWidth`) followed by `psk_id`. Like the other
		/// arms, `psk_nonce` follows the select. Domain-separates a component's PSKs
		/// from the core protocol's and from other components'.
		case application(componentID: MLS.Extensions.ComponentID, pskID: Data, nonce: Data)
	}

	/// `struct { opaque kem_output<V>; } ExternalInit;`
	public struct ExternalInitProposal: Sendable, Equatable, MLSCodable {
		public var kemOutput: Data
		public init(kemOutput: Data) { self.kemOutput = kemOutput }
		public func encode(to writer: inout MLS.Writer) throws {
			try writer.writeOpaque(kemOutput)
		}
		public init(from reader: inout MLS.Reader) throws {
			kemOutput = Data(try reader.readOpaque())
		}
	}

	/// `struct { opaque group_id<V>; ProtocolVersion version; CipherSuite
	/// cipher_suite; Extension extensions<V>; } ReInit;`
	public struct ReInitProposal: Sendable, Equatable, MLSCodable {
		public var groupID: Data
		public var version: MLS.ProtocolVersion
		public var cipherSuite: MLS.CipherSuite
		public var extensions: [Extension]

		public init(
			groupID: Data, version: MLS.ProtocolVersion, cipherSuite: MLS.CipherSuite,
			extensions: [Extension]
		) {
			self.groupID = groupID
			self.version = version
			self.cipherSuite = cipherSuite
			self.extensions = extensions
		}

		public func encode(to writer: inout MLS.Writer) throws {
			try writer.writeOpaque(groupID)
			try writer.encode(version)
			try writer.encode(cipherSuite)
			try writer.encodeExtensionList(extensions)
		}

		public init(from reader: inout MLS.Reader) throws {
			groupID = Data(try reader.readOpaque())
			version = try MLS.ProtocolVersion(from: &reader)
			cipherSuite = try MLS.CipherSuite(from: &reader)
			extensions = try reader.decodeExtensionList()
		}
	}
}

extension MLS.PreSharedKeyIdentifier {
	/// An `application` PSK's `component_id` rides the shared
	/// `MLS.Extensions.ComponentID.componentIDWireWidth` ambient (`uint16` by
	/// default; `uint32` for a fork/-08 peer) — the *same* ambient the
	/// `AppDataUpdate` proposal uses, because both encode the one `ComponentID`
	/// type and a peer tracks one draft revision.
	///
	/// The width feeds more than the proposal's wire bytes: `pskSecret` binds each
	/// PSK by its *encoded* `PreSharedKeyID` inside the `PSKLabel` (RFC 9420 §8.4),
	/// so a mismatch diverges the epoch secrets, not just the parse. To interoperate
	/// with a `uint32` peer, scope the **whole** operation that encodes or decodes
	/// an application id — the entire `committing` / `validating` / `joining` call,
	/// so the wire encode, the peer's decode, and the `PSKLabel` all agree — under
	/// `MLS.Extensions.ComponentID.$componentIDWireWidth.withValue(.uint32) { … }`.
	/// The local `applicationStorageID` key is deliberately *not* affected (it pins
	/// `uint16`), so deriving a PSK outside the scope and resolving it inside still
	/// matches. Leaving the width at `.uint16` keeps swift-mls draft-09-clean.

	/// The `psk_nonce` common to every arm — RFC 9420 §8.4 requires it "a fresh
	/// random value of length KDF.Nh" (§12.1.4 validates the length on receipt).
	public var nonce: Data {
		switch self {
		case .external(_, let nonce): nonce
		case .resumption(_, let nonce): nonce
		case .application(_, _, let nonce): nonce
		}
	}

	/// The `psktype` + type-specific select fields, *without* the trailing
	/// `psk_nonce` — the identity `encode(to:)` prepends before the nonce. `width`
	/// selects the `component_id` encoding for the `application` arm; it defaults
	/// to the ambient wire width for the on-wire encode, but `applicationStorageID`
	/// pins `.uint16` so the local key stays width-independent.
	func encodeIdentity(
		to writer: inout MLS.Writer,
		componentIDWidth width: MLS.Extensions.ComponentIDWireWidth
	) throws {
		switch self {
		case .external(let pskID, _):
			try writer.encode(MLS.PSKType.external)
			try writer.writeOpaque(pskID)
		case .resumption(let resumption, _):
			try writer.encode(MLS.PSKType.resumption)
			try writer.encode(resumption)
		case .application(let componentID, let pskID, _):
			try writer.encode(MLS.PSKType.application)
			switch width {
			case .uint16: writer.writeUInt16(componentID.rawValue)
			case .uint32: writer.writeUInt32(UInt32(componentID.rawValue))
			}
			try writer.writeOpaque(pskID)
		}
	}

	/// The key an application PSK's value is looked up under — the encoded
	/// identity *without* the `psk_nonce`, `0x03 ‖ component_id ‖ psk_id<V>`
	/// (draft-ietf-mls-extensions §4.5). `nil` for non-application ids.
	///
	/// A purely *local* lookup key — it never crosses the wire (only the full
	/// `PreSharedKeyID` does, in the proposal), so it pins the canonical `uint16`
	/// `component_id` regardless of the ambient `componentIDWireWidth`. That keeps
	/// the key stable across a width switch: a PSK derived and stored outside a
	/// `.uint32` scope still resolves against a fork commit processed inside one.
	///
	/// This lives in the same key space as external PSK ids: an adopter keying one
	/// store by both application storage ids and raw external ids must avoid
	/// external ids that begin with the `0x03` `application` tag, or an external id
	/// could shadow an application PSK. The key schedule itself stays
	/// domain-separated regardless, since it binds the full typed `PreSharedKeyID`.
	public func applicationStorageID() throws -> Data? {
		guard case .application = self else { return nil }
		var writer = MLS.Writer()
		try encodeIdentity(to: &writer, componentIDWidth: .uint16)
		return Data(writer.bytes)
	}
}

extension MLS.PreSharedKeyIdentifier: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try encodeIdentity(
			to: &writer,
			componentIDWidth: MLS.Extensions.ComponentID.componentIDWireWidth)
		try writer.writeOpaque(nonce)
	}

	public init(from reader: inout MLS.Reader) throws {
		switch try MLS.PSKType(from: &reader) {
		case .external:
			let pskID = Data(try reader.readOpaque())
			self = .external(pskID: pskID, nonce: Data(try reader.readOpaque()))
		case .resumption:
			let resumption = try MLS.ResumptionPSK(from: &reader)
			self = .resumption(resumption, nonce: Data(try reader.readOpaque()))
		case .application:
			let rawComponentID: UInt16
			switch MLS.Extensions.ComponentID.componentIDWireWidth {
			case .uint16:
				rawComponentID = try reader.readUInt16()
			case .uint32:
				// A `uint32`-form peer never *sends* an id ≥ 2^16 (it has no leaf,
				// so is unexportable), but a malformed one cannot fit our -09
				// `uint16`, so reject rather than truncate.
				let wide = try reader.readUInt32()
				guard let narrow = UInt16(exactly: wide) else {
					throw MLS.WireError.componentIDOverflowsUInt16(wide)
				}
				rawComponentID = narrow
			}
			let componentID = MLS.Extensions.ComponentID(rawValue: rawComponentID)
			let pskID = Data(try reader.readOpaque())
			self = .application(
				componentID: componentID, pskID: pskID,
				nonce: Data(try reader.readOpaque()))
		}
	}
}
