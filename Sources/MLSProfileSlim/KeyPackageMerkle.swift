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
			leafHashes: [Data], _ provider: any MLS.CipherSuiteProvider
		) throws -> Data {
			fatalError("unimplemented")
		}

		/// The inclusion proof for the leaf at `index`, path ordered from the
		/// leaf level toward the root.
		package static func proof(
			leafHashes: [Data], index: UInt32, _ provider: any MLS.CipherSuiteProvider
		) throws -> MLS.Slim.KeyPackageMerkleProof {
			fatalError("unimplemented")
		}

		/// The root `proof` reconstructs from `leafHash`, by -01 §7.1's
		/// verification walk. The draft's last condition, "the final computed
		/// hash is the Merkle root", is the caller's: the root is only known by
		/// verifying the batch signature over a `KeyPackageBatchTBS` that
		/// carries it.
		package static func root(
			verifying proof: MLS.Slim.KeyPackageMerkleProof, leafHash: Data,
			_ provider: any MLS.CipherSuiteProvider
		) throws -> Data {
			fatalError("unimplemented")
		}
	}
}
