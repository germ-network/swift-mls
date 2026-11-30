import MLSCodec
import MLSTreeKEM

extension MLS.RFC9420.UpdatePathNode {
	public var pathNode: MLS.RFC9420.PathNode {
		.init(encryptionKey: encryptionKey, encryptedPathSecrets: encryptedPathSecret)
	}

	public init(_ pathNode: MLS.RFC9420.PathNode) {
		self.init(
			encryptionKey: pathNode.encryptionKey,
			encryptedPathSecret: pathNode.encryptedPathSecrets)
	}
}
