import MLSCodec
import MLSExtensions
import MLSVocabulary
import SecretBytes

extension MLS.GroupEngine {
	package struct SecretTreeStateArchive: Codable, Sendable, Equatable {
		package var leafCount: UInt32
		package var nodeSecrets: IntegerKeyedMap<SecretField<SecretBytes>>

		package init(
			leafCount: UInt32, nodeSecrets: IntegerKeyedMap<SecretField<SecretBytes>>
		) {
			self.leafCount = leafCount
			self.nodeSecrets = nodeSecrets
		}

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case leafCount = 0
			case nodeSecrets = 1
		}
	}
}

extension MLS.GroupEngine.SecretTreeStateArchive {
	/// The Exporter Tree as its surviving node-secret frontier — never the root,
	/// so a component consumed before archiving stays unrecoverable.
	package init(exporterTree: MLS.Extensions.ExporterTree) {
		self.init(
			leafCount: MLS.Extensions.ExporterTree.leafCount.value,
			nodeSecrets: MLS.GroupEngine.IntegerKeyedMap(
				Dictionary(
					uniqueKeysWithValues: exporterTree.frontier.map {
						(
							UInt64($0.key),
							SecretField(wrappedValue: $0.value)
						)
					})))
	}

	package func restoredExporterTree(hashSize: Int) throws -> MLS.Extensions.ExporterTree {
		guard leafCount == MLS.Extensions.ExporterTree.leafCount.value else {
			throw MLS.SnapshotError.inconsistentStore(
				"exporter_tree leaf_count \(leafCount) is not 2^16")
		}
		let nodeBound = 2 * MLS.Extensions.ExporterTree.leafCount.value - 1
		var frontier: [UInt32: SecretBytes] = [:]
		for (node, secret) in nodeSecrets.entries {
			try MLS.GroupEngine.requireLength(
				secret.wrappedValue.byteCount, expected: hashSize,
				field: "exporter_tree node_secret")
			guard node < UInt64(nodeBound) else {
				throw MLS.SnapshotError.inconsistentStore(
					"exporter_tree node index \(node) outside a 2^16-leaf tree")
			}
			frontier[UInt32(node)] = secret.wrappedValue
		}
		return MLS.Extensions.ExporterTree(restoringFrontier: frontier)
	}
}
