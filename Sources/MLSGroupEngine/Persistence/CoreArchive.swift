import Foundation
import MLSCodec
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes

extension MLS.GroupEngine {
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
}

extension MLS.GroupEngine.EpochSecretsArchive {
	package init(_ secrets: MLS.EpochSecrets) {
		self.init(
			initSecret: secrets.initSecret, exporterSecret: secrets.exporterSecret,
			epochAuthenticator: secrets.epochAuthenticator,
			membershipKey: secrets.membershipKey)
	}

	package func restoredSecrets(hashSize: Int) throws -> MLS.EpochSecrets {
		try MLS.GroupEngine.requireLength(
			initSecret.byteCount, expected: hashSize, field: "init_secret")
		try MLS.GroupEngine.requireLength(
			exporterSecret.byteCount, expected: hashSize, field: "exporter_secret")
		try MLS.GroupEngine.requireLength(
			epochAuthenticator.count, expected: hashSize, field: "epoch_authenticator")
		try MLS.GroupEngine.requireLength(
			membershipKey.byteCount, expected: hashSize, field: "membership_key")
		return MLS.EpochSecrets(
			restoringInitSecret: initSecret, exporterSecret: exporterSecret,
			epochAuthenticator: epochAuthenticator, membershipKey: membershipKey)
	}
}

extension MLS.GroupEngine {
	/// The member-agnostic section of a group snapshot (spec/snapshot.md
	/// §4.1.1): every field identical across a group's local memberships.
	/// `ratchetTree` holds the profile's TLS tree encoding; everything else
	/// is profile-independent.
	package struct CoreArchive: Codable, Sendable, Equatable {
		package var groupContext: Data
		package var ratchetTree: Data
		package var interimTranscriptHash: Data
		package var epochSecrets: EpochSecretsArchive
		package var resumptionPsks: IntegerKeyedMap<SecretField<SecretBytes>>
		package var messageSecrets: IntegerKeyedMap<MessageSecretStoreArchive>
		package var retention: RetentionArchive
		/// spec/snapshot.md §4.5 defines no config keys, so this is always
		/// absent. It is optional only so a *present* config section is decoded
		/// and then rejected at restore rather than silently ignored.
		package var config: SnapshotConfig?
		/// draft-ietf-mls-extensions-08 §4.4 Exporter Tree (spec/snapshot.md
		/// §4.6): the current epoch's consuming tree as its surviving
		/// node-secret frontier, never the `application_export_secret` root, so
		/// a component consumed before archiving stays unrecoverable (RFC 9420
		/// §9.2 forward secrecy). Its `leafCount` is always 2^16. Absent only in
		/// a migration source predating the exporter tree; then the group has
		/// none until it advances an epoch.
		package var exporterTree: SecretTreeStateArchive?

		enum CodingKeys: Int, CodingKey, ArchiveIntegerCodingKey {
			case groupContext = 0
			case ratchetTree = 1
			case interimTranscriptHash = 2
			case epochSecrets = 3
			case resumptionPsks = 4
			case messageSecrets = 5
			case retention = 6
			case config = 7
			case exporterTree = 8
		}

		package init(
			groupContext: Data, ratchetTree: Data, interimTranscriptHash: Data,
			epochSecrets: EpochSecretsArchive,
			resumptionPsks: IntegerKeyedMap<SecretField<SecretBytes>>,
			messageSecrets: IntegerKeyedMap<MessageSecretStoreArchive>,
			retention: RetentionArchive, config: SnapshotConfig?,
			exporterTree: SecretTreeStateArchive?
		) {
			self.groupContext = groupContext
			self.ratchetTree = ratchetTree
			self.interimTranscriptHash = interimTranscriptHash
			self.epochSecrets = epochSecrets
			self.resumptionPsks = resumptionPsks
			self.messageSecrets = messageSecrets
			self.retention = retention
			self.config = config
			self.exporterTree = exporterTree
		}
	}
}

extension MLS.GroupEngine.CoreArchive {
	/// The core section of `core`, with `ratchetTree` already in the
	/// profile's TLS tree encoding. Only retention-window epochs are kept.
	/// Throws ``MLS/GroupError/exporterTreeUnavailable`` when the current
	/// epoch has no Exporter Tree.
	package init<P>(_ core: MLS.GroupEngine.Core<P>, ratchetTree: Data) throws {
		guard let currentExporterTree = core.exporterTrees[core.context.epoch] else {
			throw MLS.GroupError.exporterTreeUnavailable
		}
		self.init(
			groupContext: try core.context.mlsEncoded(),
			ratchetTree: ratchetTree,
			interimTranscriptHash: core.interimTranscriptHash,
			epochSecrets: MLS.GroupEngine.EpochSecretsArchive(core.epoch),
			resumptionPsks: MLS.GroupEngine.resumptionPskArchive(
				core.resumptionPsks, epoch: core.context.epoch,
				policy: core.retention),
			messageSecrets: try MLS.GroupEngine.messageSecretsArchive(
				core.messageSecrets, epoch: core.context.epoch,
				policy: core.retention),
			retention: try MLS.GroupEngine.RetentionArchive(narrowing: core.retention),
			config: nil,
			exporterTree: MLS.GroupEngine.SecretTreeStateArchive(
				exporterTree: currentExporterTree))
	}

	/// Validates this section (spec/snapshot.md §4.1.1, §4.3) and builds the
	/// engine state. `tree` decodes `ratchetTree` into the profile's tree and
	/// resolves its member roster; it runs after the epoch secrets and before
	/// the retained epochs, the format-2 restore order. `provider` backs only
	/// the length checks and the suite match, never a cryptographic operation.
	package func restoredCore<P>(
		using provider: any MLS.CipherSuiteProvider,
		tree: (_ ratchetTree: Data) throws -> (
			tree: MLS.TreeKEM.RatchetTree<P.Slot>,
			memberViews: [MLS.LeafIndex: MLS.GroupEngine.LeafView<P.Slot>]
		)
	) throws -> MLS.GroupEngine.Core<P> {
		guard config == nil else {
			throw MLS.SnapshotError.unexpectedConfig
		}

		let context = try MLS.GroupContext(mlsEncoded: groupContext)
		try context.requireEpoch(below: MLS.GroupContext.restoreEpochLimit)
		guard provider.cipherSuite == context.cipherSuite else {
			throw MLS.SnapshotError.cipherSuiteMismatch
		}
		let nh = provider.hashSize
		let nk = provider.aeadKeySize
		let nn = provider.aeadNonceSize

		try MLS.GroupEngine.requireLength(
			interimTranscriptHash.count, expected: nh, field: "interim_transcript_hash")
		let epoch = try epochSecrets.restoredSecrets(hashSize: nh)

		let (restoredTree, memberViews) = try tree(ratchetTree)

		let resumptionPsks = try MLS.GroupEngine.restoredResumptionPsks(
			from: self.resumptionPsks, epoch: context.epoch, retention: retention,
			hashSize: nh)
		let messageSecrets = try MLS.GroupEngine.restoredMessageSecrets(
			from: self.messageSecrets, context: context, contextBytes: groupContext,
			retention: retention, hashSize: nh, aeadKeySize: nk, aeadNonceSize: nn)

		var core = MLS.GroupEngine.Core<P>(
			context: context, tree: restoredTree, memberViews: memberViews,
			interimTranscriptHash: interimTranscriptHash, epoch: epoch,
			retention: retention.policy, resumptionPsks: resumptionPsks,
			messageSecrets: messageSecrets)

		// spec/snapshot.md §4.6: rebuild the Exporter Tree from its persisted
		// frontier, never a root, so consumed-component deletions survive the
		// round-trip. Absent only in a migration source that predates it; the
		// group then has none until it advances an epoch.
		if let exporterTree {
			core.exporterTrees = [
				context.epoch: try exporterTree.restoredExporterTree(hashSize: nh)
			]
		}
		return core
	}
}
