import Foundation
import MLSCodec
import MLSExtensions
import SecretBytes

extension MLS {
	/// `struct { opaque joiner_secret<V>; optional<PathSecret> path_secret;
	/// PreSharedKeyID psks<V>; } GroupSecrets;` — `PathSecret` is `opaque<V>`.
	public struct GroupSecrets: Sendable, Equatable, MLSCodable {
		/// Zeroizing, with the same custody bridges as `pathSecret`: it
		/// copies out to plaintext only at `encode` (the wire boundary) and
		/// is taken into zeroizing storage immediately at `decode`.
		public var joinerSecret: SecretBytes
		public var pathSecret: SecretBytes?
		public var psks: [PreSharedKeyIdentifier]

		public init(
			joinerSecret: SecretBytes, pathSecret: SecretBytes?,
			psks: [PreSharedKeyIdentifier]
		) {
			self.joinerSecret = joinerSecret
			self.pathSecret = pathSecret
			self.psks = psks
		}

		public func encode(to writer: inout MLS.Writer) throws {
			// Custody exit: joiner_secret and the path secret are each copied
			// out of zeroizing storage only to be written into the wire's
			// opaque<V> fields.
			try writer.writeOpaque(joinerSecret.withUnsafeBytes { Data($0) })
			try writer.encodeOptional(
				pathSecret.map { OpaqueField($0.withUnsafeBytes { Data($0) }) })
			try writer.encodeVector(psks)
		}

		public init(from reader: inout MLS.Reader) throws {
			// Custody ingress: joiner_secret arrives as wire plaintext — the
			// terminal `Data` transient this decode produces — and is copied
			// into zeroizing storage immediately. A zero-length value is
			// malformed, not merely absent (mirrors `pathSecret` below).
			let joinerBytes = try reader.readOpaque()
			guard !joinerBytes.isEmpty else {
				throw MLS.GroupError.emptyJoinerSecret
			}
			joinerSecret = try SecretBytes(bytes: joinerBytes)
			// Custody ingress: the path secret arrives as wire plaintext —
			// the terminal `Data` transient this decode produces — and is
			// copied into zeroizing storage immediately.
			pathSecret = try reader.decodeOptional(OpaqueField.self).map {
				guard !$0.data.isEmpty else {
					throw MLS.GroupError.emptyPathSecret
				}
				return try SecretBytes(bytes: $0.data)
			}
			psks = try reader.decodeVector()
		}
	}
}

/// A plain `opaque<V>` wrapper — needed only because `optional<T>`'s
/// generic conformance (`MLSCodec/Protocols.swift`) requires `T: MLSCodable`,
/// and `PathSecret`'s wire shape is bare `opaque<V>`, not a nested struct.
private struct OpaqueField: MLSCodable {
	var data: Data
	init(_ data: Data) { self.data = data }
	func encode(to writer: inout MLS.Writer) throws { try writer.writeOpaque(data) }
	init(from reader: inout MLS.Reader) throws { data = Data(try reader.readOpaque()) }
}
