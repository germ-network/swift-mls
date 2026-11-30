import MLSCodec
import MLSCrypto

extension MLS.Slim {
	/// Resolves references to large objects (-01 §6) from candidates supplied
	/// through any retrieval channel — a carrier, an application fetch, or
	/// objects kept from earlier messages — at any time.
	///
	/// Each candidate is indexed when added, under its *recomputed* reference:
	/// the key is (reference kind, cipher suite, reference value). -01 §15
	/// requires "(reference type, ciphersuite hash function, reference
	/// value)"; keying by suite rather than hash function is stricter (suites
	/// sharing a hash don't share entries) and needs no hash-identity concept.
	/// A candidate that matches no reference a caller asks for is simply
	/// never returned, which is how -01 §15's "MUST ignore objects whose hash
	/// does not match" holds.
	///
	/// A value type held by the caller, outside any group's state, so one
	/// resolver can serve many groups. It keeps everything added, including
	/// unsolicited objects a carrier brings (-01 §15: "An attacker may also
	/// surface unsolicited or malformed objects"). So feed a carrier into a
	/// resolver scoped to that message, and carry over to a longer-lived
	/// resolver only the objects that actually resolved.
	public struct LargeObjectResolver: Sendable {
		public init() {}

		/// Indexes every entry of `carrier` under `provider`'s suite.
		public mutating func add(
			_ carrier: LargeObjectCarrier, using provider: any MLS.CipherSuiteProvider
		) throws {
			fatalError("unimplemented")
		}

		/// Indexes one candidate under `provider`'s suite.
		public mutating func add<Object: Referenceable>(
			_ object: Object, using provider: any MLS.CipherSuiteProvider
		) throws {
			fatalError("unimplemented")
		}

		/// Looks `ref` up under `provider`'s suite. ``Resolution/unresolved``
		/// means no matching candidate has been added *yet*: the caller may
		/// fetch the object, add it and ask again, or drop the message (-01
		/// §6 step 3). ``Resolution/invalid(_:)`` means no candidate can
		/// ever match.
		public func resolve<Object: Referenceable>(
			_ ref: Ref<Object>, using provider: any MLS.CipherSuiteProvider
		) -> Resolution<Object> {
			fatalError("unimplemented")
		}
	}

	public enum Resolution<Object: Referenceable>: Sendable {
		case resolved(Object)
		case unresolved
		case invalid(InvalidReference)
	}

	public enum InvalidReference: Error, Sendable, Equatable {
		/// The reference is not `Nh` bytes for the suite it is resolved
		/// under (-01 §4: "`V` is the output length of the ciphersuite hash
		/// function"), so no object's hash can equal it.
		case lengthMismatch(expected: Int, actual: Int)
	}
}

extension MLS.Slim.Resolution: Equatable where Object: Equatable {}
