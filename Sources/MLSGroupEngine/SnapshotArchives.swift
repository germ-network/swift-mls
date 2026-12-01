import Foundation
import MLSCodec
import MLSVocabulary
import SecretBytes

extension MLS.GroupEngine {
	/// A CBOR **integer**-keyed map, for the `{ + uint => … }` / `{ * uint => … }`
	/// sub-maps of spec/snapshot.md §4. A plain stdlib `[UInt64: V]` cannot be
	/// used: through `Codable` its keys encode as **text** (see
	/// swift-secret-bytes `ArchiveIntegerCodingKey` — stdlib dictionary keys
	/// never conform), and the schema mandates integer keys. This coder routes
	/// every entry through a dynamic `ArchiveIntegerCodingKey`, so the values
	/// (including `SecretField` secrets) ride the archive funnel unchanged.
	///
	/// Decode reads only the integer wire keys the encoder emits. Rejecting the
	/// stray text / negative / duplicate keys a *hostile* archive could carry is
	/// the deferred §8 hostile-decode suite's job, not a round-trip obligation:
	/// this coder's output is post-AEAD-authenticated and integer-keyed by
	/// construction.
	package struct IntegerKeyedMap<Value> {
		package var entries: [UInt64: Value]

		package init(_ entries: [UInt64: Value]) { self.entries = entries }

		/// Dynamic integer coding key. `intValue` is the map entry's key; a
		/// `stringValue`-based construction is refused so a text wire key never
		/// resolves to an entry.
		struct Key: ArchiveIntegerCodingKey {
			let value: UInt64
			init(_ value: UInt64) { self.value = value }
			var intValue: Int? { Int(exactly: value) }
			var stringValue: String { String(value) }
			init?(intValue: Int) {
				guard let value = UInt64(exactly: intValue) else { return nil }
				self.value = value
			}
			init?(stringValue: String) { nil }
		}
	}

	/// A membership's own send state for one epoch (slice 3b): its two send
	/// ratchets, seeded together from one leaf secret and never carrying skipped
	/// keys (own send is strictly sequential). The next generation is NOT stored —
	/// it equals each chain's `head_generation` by construction (own chains never
	/// retire), so a separate counter would be a second wire form for one state.
	package struct OwnSendArchive: Codable, Sendable, Equatable {
		package var handshakeChain: ChainArchive
		package var applicationChain: ChainArchive

		package init(handshakeChain: ChainArchive, applicationChain: ChainArchive) {
			self.handshakeChain = handshakeChain
			self.applicationChain = applicationChain
		}

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case handshakeChain = 0
			case applicationChain = 1
		}
	}

	/// One proposed new leaf key pair in a membership's pending self-Update. The
	/// public key is opaque wire bytes; the secret is the proposed leaf HPKE
	/// private key.
	package struct PendingUpdateEntryArchive: Codable, Sendable, Equatable {
		package var publicKey: Data
		@SecretField package var secret: SecretBytes

		package init(publicKey: Data, secret: SecretBytes) {
			self.publicKey = publicKey
			self.secret = secret
		}

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case publicKey = 0
			case secret = 1
		}
	}

	/// spec/snapshot.md §4.2. `epoch_authenticator` is a plain byte string, not
	/// a `@SecretField`: it is RFC 9420 §8.7's out-of-band comparison value,
	/// non-confidential by design.
	package struct EpochSecretsArchive: Codable, Sendable, Equatable {
		@SecretField package var initSecret: SecretBytes
		@SecretField package var exporterSecret: SecretBytes
		package var epochAuthenticator: Data
		@SecretField package var membershipKey: SecretBytes

		package init(
			initSecret: SecretBytes, exporterSecret: SecretBytes,
			epochAuthenticator: Data, membershipKey: SecretBytes
		) {
			self.initSecret = initSecret
			self.exporterSecret = exporterSecret
			self.epochAuthenticator = epochAuthenticator
			self.membershipKey = membershipKey
		}

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case initSecret = 0
			case exporterSecret = 1
			case epochAuthenticator = 2
			case membershipKey = 3
		}
	}

	/// spec/snapshot.md §4.3. Slice 3b: `chains` now holds **remote** senders'
	/// ratchets only — a local membership's own send ratchet moved to its
	/// `MembershipArchive.ownSend`, so `own_next_generation` (former key 5) is
	/// gone from here.
	package struct MessageSecretStoreArchive: Codable, Sendable, Equatable {
		package var groupContext: Data
		@SecretField package var senderDataSecret: SecretBytes
		package var signatureKeys: IntegerKeyedMap<Data>
		package var secretTree: SecretTreeStateArchive
		package var chains: IntegerKeyedMap<ChainArchive>

		package init(
			groupContext: Data, senderDataSecret: SecretBytes,
			signatureKeys: IntegerKeyedMap<Data>, secretTree: SecretTreeStateArchive,
			chains: IntegerKeyedMap<ChainArchive>
		) {
			self.groupContext = groupContext
			self.senderDataSecret = senderDataSecret
			self.signatureKeys = signatureKeys
			self.secretTree = secretTree
			self.chains = chains
		}

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case groupContext = 0
			case senderDataSecret = 1
			case signatureKeys = 2
			case secretTree = 3
			case chains = 4
		}
	}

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

extension MLS.GroupEngine.IntegerKeyedMap: Encodable where Value: Encodable {
	package func encode(to encoder: Encoder) throws {
		var container = encoder.container(keyedBy: Key.self)
		for (key, value) in entries {
			// A key past Int.max would encode as a *text* key (its `intValue`
			// is nil), silently breaking the integer-keyed schema. Refuse it.
			guard Int(exactly: key) != nil else {
				throw MLS.SnapshotError.integerKeyUnrepresentable(key)
			}
			try container.encode(value, forKey: Key(key))
		}
	}
}

extension MLS.GroupEngine.IntegerKeyedMap: Decodable where Value: Decodable {
	package init(from decoder: Decoder) throws {
		let container = try decoder.container(keyedBy: Key.self)
		var entries: [UInt64: Value] = [:]
		for key in container.allKeys {
			entries[key.value] = try container.decode(Value.self, forKey: key)
		}
		self.entries = entries
	}
}

extension MLS.GroupEngine.IntegerKeyedMap: Sendable where Value: Sendable {}
extension MLS.GroupEngine.IntegerKeyedMap: Equatable where Value: Equatable {}
