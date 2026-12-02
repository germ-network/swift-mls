import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions

extension MLS.Slim {
	/// The home for every draft-robert-mls-slim-01 label and code point this
	/// target uses, in one place: the draft is pre-adoption and these are
	/// expected to churn. -01 §16's code points are "suggested" allocations,
	/// not IANA assignments, and join here when a type first uses one. Named
	/// for the revision, so moving to a later one is a visible rename at every
	/// use site rather than a silent change of values.
	public enum Draft01 {
		/// -01 §4 Table 1's RefHash labels, verbatim. They already include
		/// the "MLS 1.0 " prefix; `MLS.refHash` uses its label as given.
		public enum RefHashLabel {
			public static let hpkePublicKey = "MLS 1.0 SlimMLS HPKEPublicKey"
			public static let signaturePublicKey = "MLS 1.0 SlimMLS SignaturePublicKey"
			public static let credential = "MLS 1.0 SlimMLS Credential"
			public static let hpkeCiphertext = "MLS 1.0 SlimMLS HPKECiphertext"
			public static let signature = "MLS 1.0 SlimMLS Signature"
			public static let keyPackage = "MLS 1.0 SlimMLS KeyPackage Reference"
		}

		/// -01 §7.1's KeyPackage-batch Merkle hash labels, as given to
		/// ``hashWithLabel(_:label:value:)`` (which adds the prefix).
		public enum MerkleLabel {
			/// Labels a leaf hash over a TBS. No "MLS 1.0 " prefix here.
			public static let leaf = "SlimKeyPackageLeaf"
			/// Labels a parent hash over two child hashes. No "MLS 1.0 "
			/// prefix here.
			public static let node = "SlimKeyPackageNode"
		}

		/// -01 §7.1's batch signature label, for `SignWithLabel` and
		/// `VerifyWithLabel`.
		public enum SignatureLabel {
			/// Signs a ``MLS/Slim/KeyPackageBatchTBS``; SignWithLabel adds
			/// the "MLS 1.0 " prefix.
			public static let keyPackageBatch = "SlimKeyPackageBatchTBS"
		}

		/// `app_data_dictionary` component ids. -01 §7.2 says only "component
		/// identifier TBD" and §16 requests none. 0x8001 is the first value of
		/// draft-ietf-mls-extensions-09 §7.5's private-use range; this
		/// package's reading, not the draft's.
		public enum ComponentID {
			public static let outerKeyPackageHash = MLS.Extensions.ComponentID(0x8001)
		}

		/// -01 §7.1 uses `HashWithLabel` without defining it. This package
		/// reads it as RFC 9420 §5.2's RefHash shape with the
		/// SignWithLabel-style prefix: `Hash(struct { opaque label<V> =
		/// "MLS 1.0 " + label; opaque value<V>; })`. This package's reading,
		/// not the draft's.
		package static func hashWithLabel(
			_ provider: any MLS.CipherSuiteProvider, label: String, value: Data
		) throws -> Data {
			try MLS.refHash(provider, label: "MLS 1.0 " + label, value: value)
		}
	}
}
