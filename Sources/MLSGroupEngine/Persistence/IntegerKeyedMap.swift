import MLSCodec
import MLSVocabulary
import SecretBytes

extension MLS.GroupEngine {
	/// A CBOR **integer**-keyed map, for the `{ + uint => … }` / `{ * uint => … }`
	/// sub-maps of spec/snapshot.md §4. A plain stdlib `[UInt64: V]` cannot be
	/// used: through `Codable` its keys encode as **text** (see
	/// swift-secret-bytes `ArchiveIntegerCodingKey` — stdlib dictionary keys
	/// never conform), and the schema mandates integer keys. This coder routes
	/// every entry through a dynamic `ArchiveIntegerCodingKey`, so the values
	/// (including `SecretField` secrets) ride the archive funnel unchanged.
	///
	/// Decode reads only the integer wire keys the encoder emits. Rejecting the
	/// stray text / negative / duplicate keys a *hostile* archive could carry is
	/// the deferred §8 hostile-decode suite's job, not a round-trip obligation:
	/// this coder's output is post-AEAD-authenticated and integer-keyed by
	/// construction.
	package struct IntegerKeyedMap<Value> {
		package var entries: [UInt64: Value]

		package init(_ entries: [UInt64: Value]) { self.entries = entries }

		/// Dynamic integer coding key. `intValue` is the map entry's key; a
		/// `stringValue`-based construction is refused so a text wire key never
		/// resolves to an entry.
		struct Key: ArchiveIntegerCodingKey {
			let value: UInt64
			init(_ value: UInt64) { self.value = value }
			var intValue: Int? { Int(exactly: value) }
			var stringValue: String { String(value) }
			init?(intValue: Int) {
				guard let value = UInt64(exactly: intValue) else { return nil }
				self.value = value
			}
			init?(stringValue: String) { nil }
		}
	}
}

extension MLS.GroupEngine.IntegerKeyedMap: Encodable where Value: Encodable {
	package func encode(to encoder: Encoder) throws {
		var container = encoder.container(keyedBy: Key.self)
		for (key, value) in entries {
			// A key past Int.max would encode as a *text* key (its `intValue`
			// is nil), silently breaking the integer-keyed schema. Refuse it.
			guard Int(exactly: key) != nil else {
				throw MLS.SnapshotError.integerKeyUnrepresentable(key)
			}
			try container.encode(value, forKey: Key(key))
		}
	}
}

extension MLS.GroupEngine.IntegerKeyedMap: Decodable where Value: Decodable {
	package init(from decoder: Decoder) throws {
		let container = try decoder.container(keyedBy: Key.self)
		var entries: [UInt64: Value] = [:]
		for key in container.allKeys {
			entries[key.value] = try container.decode(Value.self, forKey: key)
		}
		self.entries = entries
	}
}

extension MLS.GroupEngine.IntegerKeyedMap: Sendable where Value: Sendable {}
extension MLS.GroupEngine.IntegerKeyedMap: Equatable where Value: Equatable {}
