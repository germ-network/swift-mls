import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSKeySchedule
import MLSTreeMath
import MLSVocabulary

extension MLS.GroupEngine {
	/// The outer fields of a private message, shared by every profile's
	/// private framing: RFC 9420 §6.3.1 `PrivateMessage` and the slim
	/// `SlimPrivateMessage`, whose sender-data encryption, content encryption
	/// and padding rules are those of RFC 9420. Only the encrypted body differs.
	package struct PrivateEnvelope: Sendable, Equatable {
		package var groupID: Data
		package var epoch: UInt64
		package var contentType: MLS.ContentType
		package var authenticatedData: Data
		package var encryptedSenderData: Data
		package var ciphertext: Data

		package init(
			groupID: Data, epoch: UInt64, contentType: MLS.ContentType,
			authenticatedData: Data, encryptedSenderData: Data, ciphertext: Data
		) {
			self.groupID = groupID
			self.epoch = epoch
			self.contentType = contentType
			self.authenticatedData = authenticatedData
			self.encryptedSenderData = encryptedSenderData
			self.ciphertext = ciphertext
		}
	}

	/// Pads `body`, encrypts it under (`key`, `nonce` with the sender data's
	/// reuse guard applied), and seals the sender data under `senderDataSecret` keyed off
	/// the resulting ciphertext sample (RFC 9420 §6.3.1-§6.3.2).
	package static func sealEnvelope(
		_ provider: any MLS.CipherSuiteProvider,
		key: Data, nonce: Data,
		senderData: MLS.Framing.SenderData,
		senderDataSecret: some ContiguousBytes,
		groupID: Data, epoch: UInt64, contentType: MLS.ContentType,
		authenticatedData: Data,
		body: Data, paddingLength: Int
	) throws -> PrivateEnvelope {
		let paddedBody = MLS.Framing.padded(body, toLength: body.count + paddingLength)
		let guardedNonce = senderData.reuseGuard.applied(to: nonce)

		let aad = MLS.Framing.PrivateContentAAD(
			groupID: groupID, epoch: epoch, contentType: contentType,
			authenticatedData: authenticatedData)
		var aadWriter = MLS.Writer()
		try aad.encode(to: &aadWriter)
		let ciphertext = try provider.aeadSeal(
			key: key, nonce: guardedNonce, aad: Data(aadWriter.bytes),
			plaintext: paddedBody)

		let senderDataAAD = MLS.Framing.SenderDataAAD(
			groupID: groupID, epoch: epoch, contentType: contentType)
		let (senderDataKey, senderDataNonce) = try MLS.Framing.senderDataKeyNonce(
			provider, secret: senderDataSecret, ciphertextSample: ciphertext)
		let encryptedSenderData = try MLS.Framing.sealSenderData(
			provider, key: senderDataKey, nonce: senderDataNonce,
			senderData: senderData, aad: senderDataAAD)

		return PrivateEnvelope(
			groupID: groupID, epoch: epoch, contentType: contentType,
			authenticatedData: authenticatedData,
			encryptedSenderData: encryptedSenderData, ciphertext: ciphertext)
	}

	/// Opens only the sender data. A stateful caller must not consume a
	/// generation on this alone: sender data is sealed under a secret every
	/// member holds, so it can be forged over garbage ciphertext.
	package static func openSenderData(
		_ provider: any MLS.CipherSuiteProvider,
		_ envelope: PrivateEnvelope,
		senderDataSecret: some ContiguousBytes
	) throws -> MLS.Framing.SenderData {
		let senderDataAAD = MLS.Framing.SenderDataAAD(
			groupID: envelope.groupID, epoch: envelope.epoch,
			contentType: envelope.contentType)
		let (senderDataKey, senderDataNonce) = try MLS.Framing.senderDataKeyNonce(
			provider, secret: senderDataSecret, ciphertextSample: envelope.ciphertext)
		return try MLS.Framing.openSenderData(
			provider, key: senderDataKey, nonce: senderDataNonce,
			ciphertext: envelope.encryptedSenderData, aad: senderDataAAD)
	}

	/// AEAD-opens the content under (`key`, `nonce` with the sender's reuse
	/// guard applied) and decodes it with `decodePadded`.
	package static func openContent<Body>(
		_ provider: any MLS.CipherSuiteProvider,
		_ envelope: PrivateEnvelope,
		senderData: MLS.Framing.SenderData,
		key: Data, nonce: Data,
		decode: (inout MLS.Reader) throws -> Body
	) throws -> Body {
		let guardedNonce = senderData.reuseGuard.applied(to: nonce)

		let aad = MLS.Framing.PrivateContentAAD(
			groupID: envelope.groupID, epoch: envelope.epoch,
			contentType: envelope.contentType,
			authenticatedData: envelope.authenticatedData)
		var aadWriter = MLS.Writer()
		try aad.encode(to: &aadWriter)
		let plaintext = try provider.aeadOpen(
			key: key, nonce: guardedNonce, aad: Data(aadWriter.bytes),
			ciphertext: envelope.ciphertext)
		return try decodePadded(plaintext, decode)
	}

	/// Decodes `body` from `plaintext`, then requires every remaining byte to
	/// be zero padding (`MLS.FramingError.paddingNotZero`).
	package static func decodePadded<Body>(
		_ plaintext: Data, _ body: (inout MLS.Reader) throws -> Body
	) throws -> Body {
		var reader = MLS.Reader(plaintext)
		let value = try body(&reader)
		guard try reader.readBytes(reader.bytesRemaining).allSatisfy({ $0 == 0 })
		else {
			throw MLS.FramingError.paddingNotZero
		}
		return value
	}
}

extension MLS.GroupEngine.Core {
	/// What a receive derivation wants to change, applied only after the
	/// content AEAD opens (RFC 9420 §9.2 "(successfully) decrypt").
	package struct PendingConsumption: Sendable {
		package let epoch: UInt64
		package let chain: MLS.GroupEngine.MessageSecrets.ChainKey
		/// nil: the key came from the skipped cache (remove it);
		/// non-nil: the chain advances to this state.
		package let advanced: MLS.KeySchedule.RatchetChain?
		package let consumedGeneration: UInt32
	}

	/// What `openPrivate` recovers before the profile verifies the framing
	/// signature over its own to-be-signed structure.
	package struct OpenedPrivate<Body> {
		package let senderData: MLS.Framing.SenderData
		/// The group context of `envelope.epoch`, which the framing signature binds.
		package let groupContext: MLS.GroupContext
		/// `envelope.epoch`'s signing key for the sender's leaf.
		package let senderSignatureKey: MLS.SignaturePublicKey
		package let body: Body
		package let pending: PendingConsumption
	}

	/// Receive-side key and nonce for `(leaf, generation, ratchet)` in `epoch`,
	/// with the consumption deferred. The RFC 9420 §15.3 bounds
	/// (`retention.maxForwardJump`, `maxSkippedKeysPerSender`) run before any
	/// derivation loop.
	package mutating func deriveMessageKey(
		epoch: UInt64, leaf: MLS.LeafIndex, generation: UInt32,
		isHandshake: Bool, _ provider: any MLS.CipherSuiteProvider
	) throws -> (key: Data, nonce: Data, pending: PendingConsumption) {
		fatalError("unimplemented")
	}

	package mutating func commitConsumption(_ pending: PendingConsumption) {
		fatalError("unimplemented")
	}

	/// Seals an already-signed, unpadded `body` as `membership`'s next own
	/// message in `epoch`, spending that membership's own send generation.
	/// The caller signs first, so a throwing signer never spends a
	/// generation. The group ID is `context.groupID`, which no epoch changes.
	package mutating func seal(
		_ body: Data, as membership: inout MLS.Membership, epoch: UInt64,
		contentType: MLS.ContentType, authenticatedData: Data,
		reuseGuard: MLS.Framing.ReuseGuard, paddingLength: Int,
		_ provider: any MLS.CipherSuiteProvider
	) throws -> MLS.GroupEngine.PrivateEnvelope {
		fatalError("unimplemented")
	}

	/// The shared private-receive order: route by group and content type,
	/// require a retained epoch, open the sender data, refuse a local leaf,
	/// refuse a sender leaf blank in that epoch, derive, then AEAD-open and
	/// check padding. The consumption is returned, not committed, so a failure
	/// consumes no generation; only a sender's first-touch chain bootstrap
	/// persists.
	package mutating func openPrivate<Body>(
		_ envelope: MLS.GroupEngine.PrivateEnvelope,
		excluding localLeaves: [MLS.LeafIndex],
		_ provider: any MLS.CipherSuiteProvider,
		decode: (inout MLS.Reader) throws -> Body
	) throws -> OpenedPrivate<Body> {
		fatalError("unimplemented")
	}
}
