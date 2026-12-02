import Foundation
import MLSCodec
import MLSCrypto
import MLSTreeMath
import MLSVocabulary

extension MLS.Slim {
	/// -01 §8.2's `RecipientIdentifierType`. Open, so a later revision's or
	/// a deployment's recipient type is expressible; its code points live in
	/// ``Draft01/RecipientIdentifierType``. Decoding a
	/// ``EncryptedGroupSecrets`` still rejects an unknown type, since a
	/// `select` arm with no defined layout can't be skipped.
	public struct RecipientIdentifierType: Hashable, Sendable {
		public let id: UInt8

		public init(id: UInt8) { self.id = id }
	}

	/// The `select` arms of -01 §8.2's `SlimEncryptedGroupSecrets`.
	public enum Recipient: Hashable, Sendable {
		case keyPackageRef(KeyPackageRef)
		/// -01 §8.2: valid only with a plaintext `WelcomeGroupInfo`.
		case leafNodeIndex(MLS.LeafIndex)

		public var recipientType: RecipientIdentifierType {
			switch self {
			case .keyPackageRef: Draft01.RecipientIdentifierType.keyPackageRef
			case .leafNodeIndex: Draft01.RecipientIdentifierType.leafNodeIndex
			}
		}
	}

	/// -01 §8.2:
	/// ```
	/// struct {
	///   RecipientIdentifierType recipient_type;
	///   select (SlimEncryptedGroupSecrets.recipient_type) {
	///     case slim_key_package_ref: SlimKeyPackageRef new_member;
	///     case leaf_node_index:      uint32 leaf_node_index;
	///   };
	///   HPKECiphertext encrypted_group_secrets;
	/// } SlimEncryptedGroupSecrets;
	/// ```
	public struct EncryptedGroupSecrets: Hashable, Sendable {
		public var recipient: Recipient
		public var encryptedGroupSecrets: MLS.HpkeCiphertext

		public init(recipient: Recipient, encryptedGroupSecrets: MLS.HpkeCiphertext) {
			self.recipient = recipient
			self.encryptedGroupSecrets = encryptedGroupSecrets
		}
	}

	/// -01 §8.3's `WelcomeGroupInfoType`. Closed: it is a `select`
	/// discriminant with no outer length, so 0 and values ≥ 3 reject as
	/// `CodecError.unknownEnumValue`.
	public enum WelcomeGroupInfoType: UInt8, MLSClosedEnum {
		case encrypted = 1
		case plaintext = 2
	}

	/// -01 §8.3:
	/// ```
	/// struct {
	///   WelcomeGroupInfoType info_type;
	///   select (WelcomeGroupInfo.info_type) {
	///     case encrypted: opaque encrypted_group_info<V>;
	///     case plaintext: SlimGroupInfo group_info;
	///   };
	/// } WelcomeGroupInfo;
	/// ```
	public enum WelcomeGroupInfo: Equatable, Sendable {
		/// Decrypts to a ``GroupInfo`` in the ``Envelope/encrypted``
		/// envelope.
		case encrypted(Data)
		/// Always in the ``Envelope/clear`` envelope (-01 §8.3).
		case plaintext(GroupInfo)

		public var infoType: WelcomeGroupInfoType {
			switch self {
			case .encrypted: .encrypted
			case .plaintext: .plaintext
			}
		}
	}

	/// -01 §8:
	/// ```
	/// struct {
	///   CipherSuite                cipher_suite;
	///   SlimEncryptedGroupSecrets  secrets<V>;
	///   optional<WelcomeGroupInfo> group_info;
	/// } SlimWelcome;
	/// ```
	/// An absent `groupInfo` is valid on the wire: the sender may omit it
	/// and the DS fills it in (-01 §8.1). A recipient must still reject a
	/// Welcome that reaches it without one (-01 §8.3).
	public struct Welcome: Equatable, Sendable {
		public var cipherSuite: MLS.CipherSuite
		public var secrets: [EncryptedGroupSecrets]
		public var groupInfo: WelcomeGroupInfo?

		public init(
			cipherSuite: MLS.CipherSuite, secrets: [EncryptedGroupSecrets],
			groupInfo: WelcomeGroupInfo?
		) {
			self.cipherSuite = cipherSuite
			self.secrets = secrets
			self.groupInfo = groupInfo
		}
	}
}

extension MLS.Slim.RecipientIdentifierType: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		fatalError("unimplemented")
	}

	public init(from reader: inout MLS.Reader) throws {
		fatalError("unimplemented")
	}
}

extension MLS.Slim.EncryptedGroupSecrets: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		fatalError("unimplemented")
	}

	public init(from reader: inout MLS.Reader) throws {
		fatalError("unimplemented")
	}
}

extension MLS.Slim.WelcomeGroupInfo: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		fatalError("unimplemented")
	}

	public init(from reader: inout MLS.Reader) throws {
		fatalError("unimplemented")
	}
}

/// Encode and decode reject a `leaf_node_index` recipient alongside an
/// encrypted `WelcomeGroupInfo` (-01 §8.2).
extension MLS.Slim.Welcome: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		fatalError("unimplemented")
	}

	public init(from reader: inout MLS.Reader) throws {
		fatalError("unimplemented")
	}
}
