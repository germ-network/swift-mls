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
		fatalError("unimplemented")
	}

	public init(from reader: inout MLS.Reader) throws {
		fatalError("unimplemented")
	}
}
