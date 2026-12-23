import MLSCodec
import SecretBytes

extension MLS {
	public struct PreSharedKeyFailure: Sendable {
		public let id: PreSharedKeyIdentifier
		/// `nil` when the closure returned `nil`.
		public let error: (any Error)?
	}

	package struct PreSharedKeyResolution {
		package private(set) var failures: [PreSharedKeyFailure] = []

		package init() {}

		package mutating func resolve(
			_ id: PreSharedKeyIdentifier,
			with psk: (PreSharedKeyIdentifier) throws -> SecretBytes?
		) throws -> SecretBytes? {
			do {
				if let secret = try psk(id) { return secret }
				failures.append(PreSharedKeyFailure(id: id, error: nil))
				return nil
			} catch {
				failures.append(PreSharedKeyFailure(id: id, error: error))
				throw error
			}
		}
	}
}
