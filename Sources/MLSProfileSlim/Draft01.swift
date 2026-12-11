import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSVocabulary

extension MLS.Slim {
	/// The home for every draft-robert-mls-slim-01 label and code point this
	/// target uses, in one place: the draft is pre-adoption and these are
	/// expected to churn. -01 §16's code points are "suggested" allocations,
	/// not IANA assignments, and join here when a type first uses one. Named
	/// for the revision, so moving to a later one is a visible rename at every
	/// use site rather than a silent change of values.
	public enum Draft01 {
		/// -01 §4 Table 1's RefHash labels, verbatim except ``proposal``. They
		/// already include the "MLS 1.0 " prefix; `MLS.refHash` uses its label
		/// as given.
		public enum RefHashLabel {
			public static let hpkePublicKey = "MLS 1.0 SlimMLS HPKEPublicKey"
			public static let signaturePublicKey = "MLS 1.0 SlimMLS SignaturePublicKey"
			public static let credential = "MLS 1.0 SlimMLS Credential"
			public static let hpkeCiphertext = "MLS 1.0 SlimMLS HPKECiphertext"
			public static let signature = "MLS 1.0 SlimMLS Signature"
			public static let keyPackage = "MLS 1.0 SlimMLS KeyPackage Reference"
			/// -01 never says what a slim `ProposalRef` hashes (§9 keeps RFC
			/// 9420's `ProposalOrRef`). This package reads it as RFC 9420 §5.2's
			/// `MakeProposalRef` with this label over the encoded slim
			/// `AuthenticatedContent`. This package's reading, not the draft's.
			public static let proposal = "MLS 1.0 Proposal Reference"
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
			/// -01 §9.4's OuterUpdateHash, also "TBD" there: the next
			/// private-use value, this package's reading.
			public static let outerUpdateHash = MLS.Extensions.ComponentID(0x8002)
		}

		/// -01 §16.2 Table 4's suggested `WireFormat` allocations (§11).
		public enum WireFormat {
			public static let welcome = MLS.WireFormat(id: 0x0007)
			public static let keyPackage = MLS.WireFormat(id: 0x0008)
			public static let groupInfo = MLS.WireFormat(id: 0x0009)
			public static let publicMessage = MLS.WireFormat(id: 0x000A)
			public static let privateMessage = MLS.WireFormat(id: 0x000B)
		}

		/// -01 §16.1 Table 3's suggested extension type allocations (§12-§14).
		public enum ExtensionType {
			public static let slimMLS = MLS.ExtensionType(rawValue: 0x000C)
			public static let slimRatchetTree = MLS.ExtensionType(rawValue: 0x000D)
			public static let slimExternalPub = MLS.ExtensionType(rawValue: 0x000E)
		}

		/// -01 §8.2's `RecipientIdentifierType` code points.
		public enum RecipientType {
			public static let keyPackageRef = MLS.Slim.RecipientIdentifierType(id: 1)
			public static let leafNodeIndex = MLS.Slim.RecipientIdentifierType(id: 2)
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
