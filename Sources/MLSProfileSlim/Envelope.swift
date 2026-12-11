import MLSCodec
import MLSFraming
import MLSVocabulary

extension MLS.Slim {
	/// Whether a structure carrying a `SignatureOrRef` travels inside an
	/// encrypted envelope, which fixes the variant it may use. -01 §5: "When
	/// either signature is carried inside an encrypted envelope, it MUST use
	/// the signature variant". §5.3, §8.3 and §9.2 require `signature_ref`
	/// for every presentation in the clear.
	public enum Envelope: Sendable, Hashable {
		/// A `PublicMessage`, a standalone `GroupInfo`, or a `GroupInfo` in a
		/// plaintext `WelcomeGroupInfo`.
		case clear
		/// A `PrivateMessageContent`, or the `GroupInfo` inside an encrypted
		/// `WelcomeGroupInfo`.
		case encrypted

		/// The slim wire format a message in this envelope is framed as.
		package var wireFormat: MLS.WireFormat {
			switch self {
			case .clear: Draft01.WireFormat.publicMessage
			case .encrypted: Draft01.WireFormat.privateMessage
			}
		}

		/// The only `SignatureOrRef` variant this envelope admits.
		public var requiredSignatureType: SignatureOrRefType {
			switch self {
			case .clear: .signatureRef
			case .encrypted: .signature
			}
		}
	}

	/// A slim structure that decodes as TLS but breaks a rule -01 places on
	/// it. Malformed TLS stays `MLS.CodecError`.
	public enum WireRuleError: Error, Sendable, Equatable {
		/// A `SignatureOrRef` whose variant its envelope forbids (-01 §5.3,
		/// §8.3, §9.2).
		case wrongSignatureType(required: SignatureOrRefType)
		/// An application or proposal message without a framing signature
		/// (-01 §9.2: "MUST be present whenever content_type is application
		/// or proposal").
		case signatureMissing(MLS.ContentType)
		/// A commit without a framing signature to which -01 §9.4's
		/// single-signature construction does not apply (-01 §9.2).
		case commitSignatureMissing
		/// A commit with a framing signature to which -01 §9.4's
		/// single-signature construction applies (-01 §9.2).
		case commitSignatureUnexpected
		/// A single-signature commit's path leaf whose `app_data_dictionary`
		/// lacks exactly one well-formed OuterUpdateHash component (-01 §9.4);
		/// also a sender's own leaf with no `app_data_dictionary` to hold one.
		case invalidOuterUpdateHash
		/// A `leaf_node_index` recipient in a Welcome whose `GroupInfo` is
		/// encrypted (-01 §8.2).
		case leafNodeIndexRecipientWithEncryptedGroupInfo
		/// A recipient identifier type with no defined layout (-01 §8.2).
		case unknownRecipientIdentifierType(RecipientIdentifierType)
		/// An RFC 9420 GroupInfo extension that -01 §13/§14 replace
		/// (`ratchet_tree`, `external_pub`).
		case replacedRFC9420Extension(MLS.ExtensionType)
		/// A group without the `slim_mls` GroupContext extension (-01 §12), a
		/// GroupContextExtensions proposal that drops it, or a leaf that does
		/// not list it in its capabilities. Only the first is -01's rule; the
		/// rest are this package's reading, not the draft's.
		case slimMLSExtensionRequired
		/// A Welcome that reached its recipient without `group_info`. The
		/// field is optional on the wire so a DS can populate it (-01 §8.1),
		/// but a recipient "MUST consider the SlimWelcome invalid" (-01 §8.3).
		case groupInfoAbsent
	}
}
