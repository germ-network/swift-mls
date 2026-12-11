import Foundation
import MLSCodec
import MLSCrypto

extension MLS.Slim {
	/// Why a KeyPackage-batch Merkle proof or batch is malformed (-01 §7.1).
	package enum KeyPackageMerkleError: Error, Sendable, Equatable {
		/// "A batch MUST contain at least one leaf"; also a proof whose
		/// `tree_size` is zero.
		case emptyBatch
		/// "`leaf_index < tree_size`" does not hold.
		case leafIndexOutOfRange
		/// The proof's path ran out before the root.
		case pathTooShort
		/// "all path entries are consumed" does not hold.
		case leftoverPathEntries
	}

	/// The -01 §7.1 KeyPackage-batch Merkle tree over leaf hashes
	/// (`HashWithLabel("SlimKeyPackageLeaf", SlimLeafNodeTBS)`). Adjacent
	/// nodes pair left to right; a level's last node without a sibling is
	/// promoted unchanged.
	package enum KeyPackageMerkle {
		/// The Merkle root over `leafHashes`, in batch order.
		package static func root(
			over leafHashes: [Data], using provider: any MLS.CipherSuiteProvider
		) throws -> Data {
			guard !leafHashes.isEmpty else { throw KeyPackageMerkleError.emptyBatch }
			var level = leafHashes
			while level.count > 1 {
				level = try nextLevel(level, using: provider)
			}
			return level[0]
		}

		/// The inclusion proof for the leaf at `index` in `leafHashes`, path
		/// ordered from the leaf level toward the root. Throws for an empty
		/// batch or an index outside it.
		package static func proof(
			forLeafAt index: UInt32, in leafHashes: [Data],
			using provider: any MLS.CipherSuiteProvider
		) throws -> MLS.Slim.KeyPackageMerkleProof {
			guard !leafHashes.isEmpty else { throw KeyPackageMerkleError.emptyBatch }
			guard let treeSize = UInt32(exactly: leafHashes.count), index < treeSize
			else {
				throw KeyPackageMerkleError.leafIndexOutOfRange
			}
			var path: [Data] = []
			var level = leafHashes
			var position = Int(index)
			while level.count > 1 {
				if !(level.count % 2 == 1 && position == level.count - 1) {
					path.append(level[position ^ 1])
				}
				level = try nextLevel(level, using: provider)
				position /= 2
			}
			return .init(leafIndex: index, treeSize: treeSize, path: path)
		}

		/// The root `proof` reconstructs from `leafHash`, by -01 §7.1's
		/// verification walk. The draft's last condition, "the final computed
		/// hash is the Merkle root", is the caller's: the root is only known by
		/// verifying the batch signature over a `KeyPackageBatchTBS` that
		/// carries it.
		package static func reconstructedRoot(
			from proof: MLS.Slim.KeyPackageMerkleProof, leafHash: Data,
			using provider: any MLS.CipherSuiteProvider
		) throws -> Data {
			guard proof.treeSize > 0 else { throw KeyPackageMerkleError.emptyBatch }
			guard proof.leafIndex < proof.treeSize else {
				throw KeyPackageMerkleError.leafIndexOutOfRange
			}
			var hash = leafHash
			var index = proof.leafIndex
			var width = proof.treeSize
			var remaining = proof.path[...]
			while width > 1 {
				if !(width % 2 == 1 && index == width - 1) {
					guard let sibling = remaining.popFirst() else {
						throw KeyPackageMerkleError.pathTooShort
					}
					hash =
						index % 2 == 1
						? try parent(
							left: sibling, right: hash, using: provider)
						: try parent(
							left: hash, right: sibling, using: provider)
				}
				index /= 2
				width -= width / 2
			}
			guard remaining.isEmpty else {
				throw KeyPackageMerkleError.leftoverPathEntries
			}
			return hash
		}

		private static func nextLevel(
			_ level: [Data], using provider: any MLS.CipherSuiteProvider
		) throws -> [Data] {
			var next = try stride(from: 0, to: level.count - 1, by: 2).map {
				try parent(left: level[$0], right: level[$0 + 1], using: provider)
			}
			if level.count % 2 == 1 { next.append(level[level.count - 1]) }
			return next
		}

		private static func parent(
			left: Data, right: Data, using provider: any MLS.CipherSuiteProvider
		) throws -> Data {
			var writer = MLS.Writer()
			try writer.writeOpaque(left)
			try writer.writeOpaque(right)
			return try Draft01.hashWithLabel(
				provider, label: Draft01.MerkleLabel.node, value: writer.data)
		}
	}
}
