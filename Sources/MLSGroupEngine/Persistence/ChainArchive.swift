import Foundation
import MLSCodec
import MLSKeySchedule
import MLSVocabulary
import SecretBytes

/// `2^32` — the format's one-past-the-last generation. spec/snapshot.md §4.3:
/// a retired `Chain` sets `head_generation` here (`head_secret` absent). Held as
/// a `UInt64` because it does not fit the in-memory `UInt32` generation counters.
private let generationCeiling: UInt64 = 1 << 32

extension MLS.GroupEngine {
	/// spec/snapshot.md §4.3 `Chain`. `headSecret` is a *plain optional* of
	/// `SecretField`, not `@SecretField var … ?`: the wrapper's `Value` must be
	/// `SecretRestorable`, which `Optional<SecretBytes>` is not. Absent
	/// (`nil`) is the retired encoding — `head_generation` is then `2^32`.
	package struct ChainArchive: Codable, Sendable, Equatable {
		package var headGeneration: UInt64
		package var headSecret: SecretField<SecretBytes>?
		package var skipped: IntegerKeyedMap<SkippedKeyArchive>

		package init(
			headGeneration: UInt64, headSecret: SecretField<SecretBytes>?,
			skipped: IntegerKeyedMap<SkippedKeyArchive>
		) {
			self.headGeneration = headGeneration
			self.headSecret = headSecret
			self.skipped = skipped
		}

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case headGeneration = 0
			case headSecret = 1
			case skipped = 2
		}
	}

	/// spec/snapshot.md §4.3 `SkippedKey`. `nonce` is plain: an AEAD nonce is
	/// not confidential (uniqueness, not secrecy, is its requirement), and the
	/// live cache holds it as `Data`.
	package struct SkippedKeyArchive: Codable, Sendable, Equatable {
		@SecretField package var key: SecretBytes
		package var nonce: Data

		package init(key: SecretBytes, nonce: Data) {
			self.key = key
			self.nonce = nonce
		}

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case key = 0
			case nonce = 1
		}
	}
}

extension MLS.GroupEngine.ChainArchive {
	package init(_ chain: MLS.KeySchedule.RatchetChain) {
		let skipped = MLS.GroupEngine.IntegerKeyedMap(
			Dictionary(
				uniqueKeysWithValues: chain.skipped.map {
					(
						UInt64($0.key),
						MLS.GroupEngine.SkippedKeyArchive(
							key: $0.value.key, nonce: $0.value.nonce)
					)
				}))
		// spec/snapshot.md §4.3 retirement: a retired chain (no head secret)
		// encodes head_generation = 2^32 with head_secret absent. The in-memory
		// `headGeneration` has wrapped to 0 at retirement, so it is not read
		// here — `headSecret == nil` is the sole retirement signal.
		if let headSecret = chain.headSecret {
			self.init(
				headGeneration: UInt64(chain.headGeneration),
				headSecret: SecretField(wrappedValue: headSecret), skipped: skipped)
		} else {
			self.init(
				headGeneration: generationCeiling, headSecret: nil, skipped: skipped
			)
		}
	}

	package func restoredChain(
		hashSize: Int, aeadKeySize: Int, aeadNonceSize: Int
	) throws -> MLS.KeySchedule.RatchetChain {
		// spec/snapshot.md §4.3: skipped keys MUST be < head_generation. This
		// runs on the on-wire UInt64 head_generation (2^32 for a retired chain)
		// BEFORE it is narrowed to the in-memory UInt32 — checking against the
		// narrowed value would reject every retired chain that carries skipped
		// keys, which is a retired chain's entire purpose.
		var restoredSkipped: [UInt32: (key: SecretBytes, nonce: Data)] = [:]
		for (generation, skippedKey) in skipped.entries {
			guard generation < headGeneration,
				let narrowed = UInt32(exactly: generation)
			else {
				throw MLS.SnapshotError.skippedGenerationNotBelowHead(
					generation: generation, headGeneration: headGeneration)
			}
			try MLS.GroupEngine.requireLength(
				skippedKey.key.byteCount, expected: aeadKeySize,
				field: "skipped.key")
			try MLS.GroupEngine.requireLength(
				skippedKey.nonce.count, expected: aeadNonceSize,
				field: "skipped.nonce")
			restoredSkipped[narrowed] = (key: skippedKey.key, nonce: skippedKey.nonce)
		}

		if let headSecret {
			guard headGeneration < generationCeiling else {
				throw MLS.SnapshotError.malformedChainRetirement(
					headGeneration: headGeneration, headSecretPresent: true)
			}
			try MLS.GroupEngine.requireLength(
				headSecret.wrappedValue.byteCount, expected: hashSize,
				field: "head_secret")
			return MLS.KeySchedule.RatchetChain(
				headGeneration: UInt32(headGeneration),
				headSecret: headSecret.wrappedValue, skipped: restoredSkipped)
		}
		// Retired: head_secret absent ⟹ head_generation MUST be 2^32; the
		// in-memory head_generation is 0 (the wrapped `.max &+ 1`).
		guard headGeneration == generationCeiling else {
			throw MLS.SnapshotError.malformedChainRetirement(
				headGeneration: headGeneration, headSecretPresent: false)
		}
		return MLS.KeySchedule.RatchetChain(
			headGeneration: 0, headSecret: nil, skipped: restoredSkipped)
	}
}
