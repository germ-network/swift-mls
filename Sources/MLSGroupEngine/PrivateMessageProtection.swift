import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSKeySchedule
import MLSSecretTree
import MLSTreeMath
import MLSVocabulary
import SecretBytes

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
	/// the resulting ciphertext sample (RFC 9420 §6.3.1-§6.3.2), and returns the
	/// resulting envelope.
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
		from envelope: PrivateEnvelope,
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
		from envelope: PrivateEnvelope,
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
		return try decodePadded(plaintext, decode: decode)
	}

	/// Decodes a `Body` from `plaintext`, then requires every remaining byte to
	/// be zero padding (`MLS.FramingError.paddingNotZero`).
	package static func decodePadded<Body>(
		_ plaintext: Data, decode: (inout MLS.Reader) throws -> Body
	) throws -> Body {
		var reader = MLS.Reader(plaintext)
		let value = try decode(&reader)
		guard try reader.readBytes(reader.bytesRemaining).allSatisfy({ $0 == 0 })
		else {
			throw MLS.FramingError.paddingNotZero
		}
		return value
	}
}

extension MLS.GroupEngine.Core {
	/// What a receive derivation wants to change, applied only after the
	/// content AEAD opens (RFC 9420 §9.2 "(successfully) decrypt"). The
	/// parenthetical is a security boundary, not pedantry: sender data is sealed
	/// under a secret every member holds, so a malicious member can forge sender
	/// data naming any (victim, generation) over garbage ciphertext. Consuming
	/// on derivation would let that forgery permanently destroy the victim's real
	/// message at that generation.
	package struct PendingConsumption: Sendable {
		package let epoch: UInt64
		package let chainKey: MLS.GroupEngine.MessageSecrets.ChainKey
		/// nil: the key came from the skipped cache (remove it);
		/// non-nil: the chain advances to this state.
		package let advancedChain: MLS.KeySchedule.RatchetChain?
		package let consumedGeneration: UInt32
	}

	/// What `openPrivate` recovers before the profile verifies the framing
	/// signature over its own to-be-signed structure.
	package struct OpenedEnvelope<Body> {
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
	/// derivation loop: the RFC's own DoS is a forged `generation = 0xffffffff`
	/// forcing billions of derivations. A sender's first-touch chain bootstrap
	/// persists even if the caller never commits the consumption.
	package mutating func deriveReceiveKey(
		epoch: UInt64, leaf: MLS.LeafIndex, generation: UInt32,
		isHandshake: Bool, _ provider: any MLS.CipherSuiteProvider
	) throws -> (key: Data, nonce: Data, pending: PendingConsumption) {
		guard var secrets = messageSecrets[epoch] else {
			throw MLS.GroupError.messageFromUnretainedEpoch(epoch: epoch)
		}
		let chainKey = MLS.GroupEngine.MessageSecrets.ChainKey(
			leaf: leaf, isHandshake: isHandshake)
		var chain: MLS.KeySchedule.RatchetChain
		if let existing = secrets.chains[chainKey] {
			chain = existing
		} else {
			// §9.1: one leaf_secret forks into BOTH the handshake and
			// application ratchets (two independent ratchets hang off each
			// leaf). Bootstrap both chains together on whichever is touched first --
			// `consumeLeafSecret` derives and deletes the tree's leaf_secret
			// in one shot, so calling it a second time for this leaf, from
			// the other ratchet's own first touch, would find nothing left
			// to derive from.
			// A replay of a fully-consumed subtree (§9.2) surfaces as
			// `generationAlreadyConsumed`, matchable by callers, rather than the
			// secret tree's own error.
			let leafSecret: SecretBytes
			do {
				leafSecret = try secrets.tree.consumeLeafSecret(for: leaf, provider)
			} catch MLS.SecretTree.SecretTreeError.subtreeExhausted {
				throw MLS.GroupError.generationAlreadyConsumed(
					generation: 0)
			}
			let handshakeChain = MLS.KeySchedule.RatchetChain(
				headGeneration: 0,
				headSecret: try MLS.KeySchedule.handshakeRatchetSecret(
					provider, leafSecret: leafSecret))
			let applicationChain = MLS.KeySchedule.RatchetChain(
				headGeneration: 0,
				headSecret: try MLS.KeySchedule.applicationRatchetSecret(
					provider, leafSecret: leafSecret))
			secrets.chains[
				MLS.GroupEngine.MessageSecrets.ChainKey(
					leaf: leaf, isHandshake: true)] =
				handshakeChain
			secrets.chains[
				MLS.GroupEngine.MessageSecrets.ChainKey(
					leaf: leaf, isHandshake: false)] =
				applicationChain
			chain = isHandshake ? handshakeChain : applicationChain
			messageSecrets[epoch] = secrets
		}

		// Below the head: either a retained skipped key, or consumed.
		if generation < chain.headGeneration {
			guard let cached = chain.skipped[generation] else {
				throw MLS.GroupError.generationAlreadyConsumed(
					generation: generation)
			}
			return (
				cached.key.withUnsafeBytes { Data($0) }, cached.nonce,
				PendingConsumption(
					epoch: epoch, chainKey: chainKey, advancedChain: nil,
					consumedGeneration: generation)
			)
		}

		guard let headSecret = chain.headSecret else {
			throw MLS.GroupError.generationAlreadyConsumed(
				generation: generation)
		}
		let jump = generation - chain.headGeneration
		guard jump <= UInt32(retention.maxForwardJump) else {
			throw MLS.GroupError.generationJumpTooLarge(
				requested: generation, head: chain.headGeneration)
		}

		// Walk forward, caching skipped keys (bounded) and deleting the
		// skipped ratchet secrets by construction — each loop iteration's
		// secret exists only in this frame.
		var advanced = chain
		var secret = headSecret
		var stepped: (key: Data, nonce: Data)?
		for g in chain.headGeneration...generation {
			let step = try MLS.KeySchedule.ratchetStep(
				provider, secret: secret, generation: g)
			if g == generation {
				stepped = (step.key, step.nonce)
			} else {
				advanced.skipped[g] = (try SecretBytes(bytes: step.key), step.nonce)
			}
			secret = step.nextSecret
		}
		guard advanced.skipped.count <= retention.maxSkippedKeysPerSender else {
			throw MLS.GroupError.tooManySkippedKeys(leaf: leaf)
		}
		advanced.headGeneration = generation &+ 1
		advanced.headSecret = generation == .max ? nil : secret
		guard let result = stepped else {
			// Unreachable: the loop always executes its final iteration.
			throw MLS.GroupError.generationAlreadyConsumed(
				generation: generation)
		}
		return (
			result.key, result.nonce,
			PendingConsumption(
				epoch: epoch, chainKey: chainKey, advancedChain: advanced,
				consumedGeneration: generation)
		)
	}

	/// Applies a receive derivation's deferred consumption once the content
	/// AEAD has opened; a no-op if the epoch is no longer retained.
	package mutating func commitConsumption(_ pending: PendingConsumption) {
		guard var secrets = messageSecrets[pending.epoch] else { return }
		if let advanced = pending.advancedChain {
			secrets.chains[pending.chainKey] = advanced
		} else {
			secrets.chains[pending.chainKey]?.skipped[pending.consumedGeneration] = nil
		}
		messageSecrets[pending.epoch] = secrets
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
		guard let secrets = messageSecrets[epoch] else {
			throw MLS.GroupError.messageFromUnretainedEpoch(epoch: epoch)
		}
		let (key, nonce, generation) = try deriveOwnSendKey(
			&membership, epoch: epoch, isHandshake: contentType != .application,
			provider)
		return try MLS.GroupEngine.sealEnvelope(
			provider, key: key, nonce: nonce,
			senderData: MLS.Framing.SenderData(
				leafIndex: membership.leafIndex, generation: generation,
				reuseGuard: reuseGuard),
			senderDataSecret: secrets.senderDataSecret,
			groupID: context.groupID, epoch: epoch, contentType: contentType,
			authenticatedData: authenticatedData,
			body: body, paddingLength: paddingLength)
	}

	/// The shared private-receive order: route by group and content type,
	/// require a retained epoch, open the sender data, refuse a local leaf,
	/// refuse a sender leaf blank in that epoch, derive, then AEAD-open and
	/// check padding. The consumption is returned, not committed, so a failure
	/// consumes no generation; only a sender's first-touch chain bootstrap
	/// persists.
	package mutating func openPrivate<Body>(
		_ envelope: MLS.GroupEngine.PrivateEnvelope,
		localLeaves: [MLS.LeafIndex],
		_ provider: any MLS.CipherSuiteProvider,
		decode: (inout MLS.Reader) throws -> Body
	) throws -> OpenedEnvelope<Body> {
		guard envelope.groupID == context.groupID else {
			throw MLS.GroupError.wrongGroup
		}
		guard [.application, .proposal, .commit].contains(envelope.contentType)
		else {
			throw MLS.GroupError.wrongContentType(envelope.contentType)
		}
		guard let secrets = messageSecrets[envelope.epoch] else {
			throw MLS.GroupError.messageFromUnretainedEpoch(epoch: envelope.epoch)
		}

		let senderData = try MLS.GroupEngine.openSenderData(
			provider, from: envelope, senderDataSecret: secrets.senderDataSecret)
		// A message framed by any local leaf is this device's own: refuse it
		// cleanly here rather than let it fall through to a ratchet derivation
		// that fails later (that leaf's secret was spent by its own send).
		guard !localLeaves.contains(senderData.leafIndex) else {
			throw MLS.GroupError.cannotDecryptOwnMessage
		}
		// `epoch`'s frozen signing key for the sender's leaf, which the profile
		// verifies the framing signature against. Checked BEFORE deriving any
		// message key: a leaf blank in the framing epoch can never authenticate,
		// so a forged `sender_data` naming a blank leaf must not make the
		// receiver bootstrap and walk that leaf's ratchet.
		guard let senderSignatureKey = secrets.signatureKeys[senderData.leafIndex]
		else {
			throw MLS.GroupError.blankSenderLeaf
		}
		let (key, nonce, pending) = try deriveReceiveKey(
			epoch: envelope.epoch, leaf: senderData.leafIndex,
			generation: senderData.generation,
			isHandshake: envelope.contentType != .application, provider)

		let body = try MLS.GroupEngine.openContent(
			provider, from: envelope, senderData: senderData, key: key, nonce: nonce,
			decode: decode)
		return OpenedEnvelope(
			senderData: senderData, groupContext: secrets.groupContext,
			senderSignatureKey: senderSignatureKey, body: body, pending: pending)
	}

	/// Key, nonce and generation for `membership`'s next own send in `epoch`,
	/// advancing that membership's own ratchet. The send side derives through
	/// the same secret tree the receive side uses, but the own leaf's chain
	/// lives on the `Membership`, not in the shared message-secret store, so two
	/// local memberships never share a send position and each spends its own
	/// generation.
	///
	/// Consumption is immediate (our own send cannot "fail to decrypt"), and the
	/// generation returned is the one that was spent. Send is strictly
	/// sequential — the requested generation is always the chain head — so this
	/// walks exactly one step and never caches a skipped key.
	private mutating func deriveOwnSendKey(
		_ membership: inout MLS.Membership, epoch: UInt64, isHandshake: Bool,
		_ provider: any MLS.CipherSuiteProvider
	) throws -> (key: Data, nonce: Data, generation: UInt32) {
		// A member frames only in its current epoch; a tag from any other epoch
		// is stale state to discard, never a ratchet to resume — this is the
		// structural bar against carrying a generation across an epoch (§9.1).
		if membership.ownSend.epoch != epoch {
			membership.ownSend = MLS.Membership.OwnSendState(
				epoch: epoch)
		}
		let generation = membership.ownSend.nextGeneration(
			isHandshake: isHandshake)
		guard generation != .max else {
			throw MLS.GroupError.sendGenerationExhausted
		}

		// Seed both own ratchets together from a single consumed leaf secret on
		// the first send this epoch (§9.1: one leaf_secret forks into both). The
		// leaf secret is consumed from — and deleted in — the shared message-secret
		// tree; the resulting chains are held on the membership.
		if membership.ownSend.handshakeChain == nil {
			guard var store = messageSecrets[epoch] else {
				throw MLS.GroupError.messageFromUnretainedEpoch(
					epoch: epoch)
			}
			let leaf = membership.leafIndex
			let leafSecret: SecretBytes
			do {
				leafSecret = try store.tree.consumeLeafSecret(for: leaf, provider)
			} catch MLS.SecretTree.SecretTreeError.subtreeExhausted {
				throw MLS.GroupError.generationAlreadyConsumed(
					generation: 0)
			}
			messageSecrets[epoch] = store
			membership.ownSend.handshakeChain =
				MLS.KeySchedule.RatchetChain(
					headGeneration: 0,
					headSecret: try MLS.KeySchedule.handshakeRatchetSecret(
						provider, leafSecret: leafSecret))
			membership.ownSend.applicationChain =
				MLS.KeySchedule.RatchetChain(
					headGeneration: 0,
					headSecret: try MLS.KeySchedule.applicationRatchetSecret(
						provider, leafSecret: leafSecret))
		}

		var chain =
			isHandshake
			? membership.ownSend.handshakeChain!
			: membership.ownSend.applicationChain!
		// generation == chain.headGeneration by construction (sequential send).
		guard let headSecret = chain.headSecret else {
			throw MLS.GroupError.generationAlreadyConsumed(
				generation: generation)
		}
		let step = try MLS.KeySchedule.ratchetStep(
			provider, secret: headSecret, generation: generation)
		// Advance the chain (the sole send position): its new head IS the next
		// generation. `generation != .max` was guarded above, so the head never
		// wraps and the chain never retires.
		chain.headGeneration = generation + 1
		chain.headSecret = step.nextSecret
		if isHandshake {
			membership.ownSend.handshakeChain = chain
		} else {
			membership.ownSend.applicationChain = chain
		}
		return (step.key, step.nonce, generation)
	}
}
