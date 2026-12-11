import MLSCodec
import MLSTreeKEM

extension MLS.RFC9420.UpdatePathNode {
	package var pathNode: MLS.RFC9420.PathNode {
		.init(encryptionKey: encryptionKey, encryptedPathSecrets: encryptedPathSecret)
	}
}

extension MLS.RFC9420.UpdatePath {
	/// The wire path for a sender's own `pathNodes`, which carry every
	/// ciphertext. A missing one means a received path was passed.
	package init(leafNode: MLS.RFC9420.LeafNode, pathNodes: [MLS.RFC9420.PathNode]) throws {
		var nodes: [MLS.RFC9420.UpdatePathNode] = []
		for (pathIndex, node) in pathNodes.enumerated() {
			var ciphertexts: [MLS.HpkeCiphertext] = []
			for (position, ciphertext) in node.encryptedPathSecrets.enumerated() {
				guard let ciphertext else {
					throw MLS.TreeKEM.TreeError.unresolvedPathSecretCiphertext(
						pathIndex: pathIndex, position: position)
				}
				ciphertexts.append(ciphertext)
			}
			nodes.append(
				.init(
					encryptionKey: node.encryptionKey,
					encryptedPathSecret: ciphertexts))
		}
		self.init(leafNode: leafNode, nodes: nodes)
	}
}
