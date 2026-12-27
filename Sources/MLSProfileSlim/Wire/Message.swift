import MLSCodec
import MLSFraming
import MLSVocabulary

extension MLS.Slim {
	/// -01 §11's `MLSMessage` with its five slim cases. Decoding rejects
	/// every other wire format, RFC 9420's included (-01 §11: "A recipient
	/// MUST reject any RFC 9420 wire format"), with
	/// `MLS.WireError.unknownWireFormat`, and a version other than `mls10`
	/// with `MLS.WireError.unsupportedProtocolVersion`.
	public enum Message: Sendable, Equatable {
		case welcome(Welcome)
		case keyPackage(KeyPackage)
		/// A standalone GroupInfo, so in the ``Envelope/clear`` envelope.
		case groupInfo(GroupInfo)
		case publicMessage(PublicMessage)
		case privateMessage(MLS.PrivateMessage)

		public var wireFormat: MLS.WireFormat {
			switch self {
			case .welcome: Draft01.WireFormat.welcome
			case .keyPackage: Draft01.WireFormat.keyPackage
			case .groupInfo: Draft01.WireFormat.groupInfo
			case .publicMessage: Draft01.WireFormat.publicMessage
			case .privateMessage: Draft01.WireFormat.privateMessage
			}
		}
	}
}

extension MLS.Slim.Message: MLSCodable {
	public func encode(to writer: inout MLS.Writer) throws {
		try writer.encode(MLS.ProtocolVersion.mls10)
		try writer.encode(wireFormat)
		switch self {
		case .welcome(let welcome): try writer.encode(welcome)
		case .keyPackage(let keyPackage):
			// RFC 9420 §10 requires MLSMessage.version to match the KeyPackage's version.
			guard keyPackage.outerKeyPackage.version == .mls10 else {
				throw MLS.WireError.unsupportedProtocolVersion(
					keyPackage.outerKeyPackage.version)
			}
			try writer.encode(keyPackage)
		case .groupInfo(let groupInfo):
			try groupInfo.encode(in: .clear, to: &writer)
		case .publicMessage(let message): try writer.encode(message)
		case .privateMessage(let message): try writer.encode(message)
		}
	}

	public init(from reader: inout MLS.Reader) throws {
		let version = try MLS.ProtocolVersion(from: &reader)
		guard version == .mls10 else {
			throw MLS.WireError.unsupportedProtocolVersion(version)
		}
		let wireFormat = try MLS.WireFormat(from: &reader)
		switch wireFormat {
		case MLS.Slim.Draft01.WireFormat.welcome:
			self = .welcome(try reader.decode())
		case MLS.Slim.Draft01.WireFormat.keyPackage:
			let keyPackage = try MLS.Slim.KeyPackage(from: &reader)
			// RFC 9420 §10: the carried KeyPackage's version must match MLSMessage.version.
			guard keyPackage.outerKeyPackage.version == version else {
				throw MLS.WireError.unsupportedProtocolVersion(
					keyPackage.outerKeyPackage.version)
			}
			self = .keyPackage(keyPackage)
		case MLS.Slim.Draft01.WireFormat.groupInfo:
			self = .groupInfo(
				try MLS.Slim.GroupInfo.decode(in: .clear, from: &reader))
		case MLS.Slim.Draft01.WireFormat.publicMessage:
			self = .publicMessage(try reader.decode())
		case MLS.Slim.Draft01.WireFormat.privateMessage:
			self = .privateMessage(try reader.decode())
		default:
			throw MLS.WireError.unknownWireFormat(wireFormat)
		}
	}
}
