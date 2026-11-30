import MLSCodec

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
	}
}
