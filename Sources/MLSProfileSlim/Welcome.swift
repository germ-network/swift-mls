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
		/// -01 §8.2: rejected beside an encrypted `WelcomeGroupInfo`.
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
		writer.writeUInt8(id)
	}

	public init(from reader: inout MLS.Reader) throws {
		id = try reader.readUInt8()
	}
}

extension MLS.Slim.EncryptedGroupSecrets: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encode(recipient.recipientType)
		switch recipient {
		case .keyPackageRef(let ref): try writer.encode(ref)
		case .leafNodeIndex(let index): try writer.encode(index)
		}
		try writer.encode(encryptedGroupSecrets)
	}

	public init(from reader: inout MLS.Reader) throws {
		let recipientType = try MLS.Slim.RecipientIdentifierType(from: &reader)
		let recipient: MLS.Slim.Recipient
		switch recipientType {
		case MLS.Slim.Draft01.RecipientIdentifierType.keyPackageRef:
			recipient = .keyPackageRef(try reader.decode())
		case MLS.Slim.Draft01.RecipientIdentifierType.leafNodeIndex:
			recipient = .leafNodeIndex(try reader.decode())
		default:
			throw MLS.Slim.WireRuleError.unknownRecipientIdentifierType(
				recipientType)
		}
		self.recipient = recipient
		encryptedGroupSecrets = try reader.decode()
	}
}

extension MLS.Slim.WelcomeGroupInfo: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encode(infoType)
		switch self {
		case .encrypted(let data):
			try writer.writeOpaque(data)
		case .plaintext(let groupInfo):
			try groupInfo.encode(in: .clear, to: &writer)
		}
	}

	public init(from reader: inout MLS.Reader) throws {
		switch try MLS.Slim.WelcomeGroupInfoType(from: &reader) {
		case .encrypted:
			self = .encrypted(Data(try reader.readOpaque()))
		case .plaintext:
			self = .plaintext(
				try MLS.Slim.GroupInfo.decode(in: .clear, from: &reader))
		}
	}
}

/// Encode and decode reject a `leaf_node_index` recipient alongside an
/// encrypted `WelcomeGroupInfo` (-01 §8.2).
extension MLS.Slim.Welcome: MLSCodable {
	private static func validateRecipients(
		_ secrets: [MLS.Slim.EncryptedGroupSecrets],
		groupInfo: MLS.Slim.WelcomeGroupInfo?
	) throws {
		if case .encrypted = groupInfo,
			secrets.contains(where: {
				if case .leafNodeIndex = $0.recipient { return true }
				return false
			})
		{
			throw MLS.Slim.WireRuleError.leafNodeIndexRecipientWithEncryptedGroupInfo
		}
	}

	public func encode(to writer: inout MLS.Writer) throws {
		try Self.validateRecipients(secrets, groupInfo: groupInfo)
		try writer.encode(cipherSuite)
		try writer.encodeVector(secrets)
		try writer.encodeOptional(groupInfo)
	}

	public init(from reader: inout MLS.Reader) throws {
		cipherSuite = try reader.decode()
		secrets = try reader.decodeVector()
		groupInfo = try reader.decodeOptional(MLS.Slim.WelcomeGroupInfo.self)
		try Self.validateRecipients(secrets, groupInfo: groupInfo)
	}
}
