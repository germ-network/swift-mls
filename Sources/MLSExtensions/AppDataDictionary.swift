import Foundation
import MLSCodec

extension MLS.Extensions {
	/// draft-ietf-mls-extensions-09 §4.6:
	/// ```
	/// struct { ComponentID component_id; opaque data<V>; } ComponentData;
	/// struct { ComponentData component_data<V>; } AppDataDictionary;
	/// ```
	/// "The entries in the component_data MUST be sorted by component_id, and
	/// there MUST be at most one entry for each component_id." Holding the
	/// entries as a dictionary makes a duplicate unconstructable; encoding
	/// emits them in ascending `component_id` order, and decoding rejects
	/// input that is out of order or repeats an id.
	///
	/// `component_id` rides the ambient `ComponentID.componentIDWireWidth`,
	/// like `AppDataUpdate`; the explicit-width coders take it as a parameter.
	/// Processing the dictionary (which components a group knows, applying
	/// `AppDataUpdate`) belongs to a profile, not here.
	public struct AppDataDictionary: Sendable, Equatable {
		public var components: [ComponentID: Data]

		public init(_ components: [ComponentID: Data] = [:]) {
			self.components = components
		}

		/// The `app_data_dictionary` extension type — draft-09 §7.2.1, "Value:
		/// 0x0006 (suggested)". The substrate holds only the number; the
		/// extensible `ExtensionType` enum lives in a profile.
		public static let extensionType: UInt16 = 0x0006
	}
}

extension MLS.Extensions.AppDataDictionary {
	public enum WireError: Error, Sendable, Equatable {
		/// An entry's `component_id` is lower than the one before it.
		case unsorted(MLS.Extensions.ComponentID)
		/// An entry repeats the `component_id` before it.
		case duplicate(MLS.Extensions.ComponentID)
	}
}

extension MLS.Extensions.AppDataDictionary: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try encode(
			to: &writer,
			componentIDWidth: MLS.Extensions.ComponentID.componentIDWireWidth)
	}

	public init(from reader: inout MLS.Reader) throws {
		try self.init(
			from: &reader,
			componentIDWidth: MLS.Extensions.ComponentID.componentIDWireWidth)
	}

	public func encode(
		to writer: inout MLS.Writer,
		componentIDWidth width: MLS.Extensions.ComponentIDWireWidth
	) throws {
		var entries = MLS.Writer()
		for (id, data) in components.sorted(by: { $0.key.rawValue < $1.key.rawValue }) {
			id.encode(to: &entries, width: width)
			try entries.writeOpaque(data)
		}
		try writer.writeOpaque(entries.bytes)
	}

	public init(
		from reader: inout MLS.Reader,
		componentIDWidth width: MLS.Extensions.ComponentIDWireWidth
	) throws {
		var entries = MLS.Reader(try reader.readOpaque())
		var components: [MLS.Extensions.ComponentID: Data] = [:]
		var previous: MLS.Extensions.ComponentID?
		while !entries.isEmpty {
			let id = try MLS.Extensions.ComponentID(from: &entries, width: width)
			if let previous {
				if id == previous { throw WireError.duplicate(id) }
				if id.rawValue < previous.rawValue { throw WireError.unsorted(id) }
			}
			components[id] = Data(try entries.readOpaque())
			previous = id
		}
		self.init(components)
	}
}
