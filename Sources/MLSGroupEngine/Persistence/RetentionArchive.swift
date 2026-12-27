import Foundation
import MLSCodec
import MLSVocabulary
import SecretBytes

extension MLS.GroupEngine {
	/// spec/snapshot.md §4.4. Each value < 2^32, so `UInt32` is the exact type.
	package struct RetentionArchive: Codable, Sendable, Equatable {
		package var resumptionPskDepth: UInt32
		package var messageSecretsDepth: UInt32
		package var maxForwardJump: UInt32
		package var maxSkippedKeysPerSender: UInt32

		package init(
			resumptionPskDepth: UInt32, messageSecretsDepth: UInt32,
			maxForwardJump: UInt32, maxSkippedKeysPerSender: UInt32
		) {
			self.resumptionPskDepth = resumptionPskDepth
			self.messageSecretsDepth = messageSecretsDepth
			self.maxForwardJump = maxForwardJump
			self.maxSkippedKeysPerSender = maxSkippedKeysPerSender
		}

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case resumptionPskDepth = 0
			case messageSecretsDepth = 1
			case maxForwardJump = 2
			case maxSkippedKeysPerSender = 3
		}
	}
}

extension MLS.GroupEngine.RetentionArchive {
	package init(narrowing policy: MLS.RetentionPolicy) throws {
		func field(_ value: Int, _ name: String) throws -> UInt32 {
			guard let narrowed = UInt32(exactly: value) else {
				throw MLS.SnapshotError.retentionValueOutOfRange(
					field: name, value: UInt64(clamping: value))
			}
			return narrowed
		}
		self.init(
			resumptionPskDepth: try field(
				policy.resumptionPskDepth, "resumption_psk_depth"),
			messageSecretsDepth: try field(
				policy.messageSecretsDepth, "message_secrets_depth"),
			maxForwardJump: try field(policy.maxForwardJump, "max_forward_jump"),
			maxSkippedKeysPerSender: try field(
				policy.maxSkippedKeysPerSender, "max_skipped_keys_per_sender"))
	}

	package var policy: MLS.RetentionPolicy {
		MLS.RetentionPolicy(
			resumptionPskDepth: Int(resumptionPskDepth),
			messageSecretsDepth: Int(messageSecretsDepth),
			maxForwardJump: Int(maxForwardJump),
			maxSkippedKeysPerSender: Int(maxSkippedKeysPerSender))
	}
}

/// The oldest epoch a `depth`-bounded window retains at `epoch` (saturating
/// at 0), matching the live pruning floors.
private func retentionFloor(epoch: UInt64, depth: UInt64) -> UInt64 {
	epoch >= depth ? epoch - depth : 0
}

extension MLS.GroupEngine {
	/// The resumption PSKs within the retention window.
	package static func resumptionPskArchive(
		_ psks: [UInt64: SecretBytes], epoch: UInt64, policy: MLS.RetentionPolicy
	) -> IntegerKeyedMap<SecretField<SecretBytes>> {
		let floor = retentionFloor(epoch: epoch, depth: UInt64(policy.resumptionPskDepth))
		return IntegerKeyedMap(
			psks.filter { $0.key >= floor }.mapValues { SecretField(wrappedValue: $0) })
	}

	/// spec/snapshot.md §4.1.1 key 4: within the retention window, never empty,
	/// current epoch always retained.
	package static func restoredResumptionPsks(
		from map: IntegerKeyedMap<SecretField<SecretBytes>>, epoch: UInt64,
		retention: RetentionArchive, hashSize: Int
	) throws -> [UInt64: SecretBytes] {
		guard !map.entries.isEmpty else {
			throw MLS.SnapshotError.unexpectedlyEmpty(field: "resumption_psks")
		}
		let floor = retentionFloor(
			epoch: epoch, depth: UInt64(retention.resumptionPskDepth))
		var psks: [UInt64: SecretBytes] = [:]
		for (epochKey, secret) in map.entries {
			try requireLength(
				secret.wrappedValue.byteCount, expected: hashSize,
				field: "resumption_psk")
			guard epochKey <= epoch, epochKey >= floor else {
				throw MLS.SnapshotError.inconsistentStore(
					"resumption_psk epoch \(epochKey) outside window [\(floor), \(epoch)]"
				)
			}
			psks[epochKey] = secret.wrappedValue
		}
		guard psks[epoch] != nil else {
			throw MLS.SnapshotError.inconsistentStore(
				"resumption_psks missing current epoch \(epoch)")
		}
		return psks
	}

	/// Message secrets are pruned lazily by the live layer, so after a depth
	/// decrease the live map can hold epochs outside the window, which restore
	/// rejects; only the window-conformant subset is archived.
	package static func messageSecretsArchive(
		_ stores: [UInt64: MessageSecrets], epoch: UInt64, policy: MLS.RetentionPolicy
	) throws -> IntegerKeyedMap<MessageSecretStoreArchive> {
		let floor = retentionFloor(epoch: epoch, depth: UInt64(policy.messageSecretsDepth))
		return IntegerKeyedMap(
			try stores.filter { $0.key >= floor }.mapValues {
				try MessageSecretStoreArchive($0)
			})
	}

	/// spec/snapshot.md §4.1.1 key 5: epochs at most the current one and within
	/// depth, never empty, current epoch always present.
	package static func restoredMessageSecrets(
		from map: IntegerKeyedMap<MessageSecretStoreArchive>, context: MLS.GroupContext,
		contextBytes: Data, retention: RetentionArchive,
		hashSize: Int, aeadKeySize: Int, aeadNonceSize: Int
	) throws -> [UInt64: MessageSecrets] {
		guard !map.entries.isEmpty else {
			throw MLS.SnapshotError.unexpectedlyEmpty(field: "message_secrets")
		}
		let floor = retentionFloor(
			epoch: context.epoch, depth: UInt64(retention.messageSecretsDepth))
		var stores: [UInt64: MessageSecrets] = [:]
		for (epochKey, storeArchive) in map.entries {
			guard epochKey <= context.epoch, epochKey >= floor else {
				throw MLS.SnapshotError.inconsistentStore(
					"message_secrets epoch \(epochKey) outside window "
						+ "[\(floor), \(context.epoch)]")
			}
			stores[epochKey] = try storeArchive.restoredStore(
				epoch: epochKey, topLevel: context,
				topLevelContextBytes: contextBytes,
				hashSize: hashSize, aeadKeySize: aeadKeySize,
				aeadNonceSize: aeadNonceSize)
		}
		guard stores[context.epoch] != nil else {
			throw MLS.SnapshotError.inconsistentStore(
				"message_secrets missing current epoch \(context.epoch)")
		}
		return stores
	}
}
