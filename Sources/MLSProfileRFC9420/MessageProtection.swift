import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSGroupEngine
import MLSKeySchedule
import MLSTreeMath

extension MLS.RFC9420.Group {

	typealias MessageSecrets = MLS.GroupEngine.MessageSecrets

	typealias PendingConsumption = MLS.GroupEngine.Core<MLS.RFC9420.EngineProjection>
		.PendingConsumption
}

extension MLS.RFC9420.Group {
	/// Install the new epoch's message state into `self` and prune to the
	/// retention window. Only `create` installs directly (it builds a group, not a
	/// delta); every commit — receive and send alike — composes the
	/// new epoch via the D17 delta's `apply(onto:)` instead.
	mutating func installMessageSecrets(
		context: MLS.RFC9420.GroupContext,
		senderDataSecret: some ContiguousBytes, encryptionSecret: some ContiguousBytes,
		applicationExportSecret: some ContiguousBytes,
		tree: MLS.RFC9420.RatchetTree,
		_ provider: any MLS.CipherSuiteProvider
	) throws {
		try core.state.installMessageSecrets(
			context: context, senderDataSecret: senderDataSecret,
			encryptionSecret: encryptionSecret,
			applicationExportSecret: applicationExportSecret, tree: tree)
	}

	mutating func deriveMessageKey(
		epoch: UInt64, leaf: MLS.LeafIndex, generation: UInt32,
		isHandshake: Bool, _ provider: any MLS.CipherSuiteProvider
	) throws -> (key: Data, nonce: Data, pending: PendingConsumption) {
		try core.state.deriveReceiveKey(
			epoch: epoch, leaf: leaf, generation: generation,
			isHandshake: isHandshake, provider)
	}

	mutating func commitConsumption(_ pending: PendingConsumption) {
		core.state.commitConsumption(pending)
	}
}

extension MLS.RFC9420.Group {
	public enum UnprotectedContent: Sendable {
		case application(Data)
		/// The authenticated proposal, ready for `ProposalStore.insert`.
		/// `unprotect` has already checked its AEAD and signature, so it is a
		/// `VerifiedProposal` — the store's non-fabricable capability — and the
		/// ref binds the framed content, which `insert` derives now rather than
		/// this call computing it up front.
		case proposal(MLS.RFC9420.VerifiedProposal)
		/// A commit needs the full processing pipeline. This hands back the
		/// authenticated frame for inspection only: the processing core is gated
		/// on a `VerifiedCommit` minted internally (D17 §2.1, M-1), so a raw
		/// `AuthenticatedContent` cannot be re-applied through the public API, and
		/// a bare `unprotect` has already consumed the ratchet. To *apply* a
		/// private-framed commit, route by `wireFormat`/`contentType` and call
		/// `validating(commit:)` on the `PrivateMessage` (then `apply(onto:)`)
		/// instead of `unprotect`.
		case commit(MLS.RFC9420.AuthenticatedContent)
	}

	public struct Unprotected: Sendable {
		/// The leaf that framed this message — **a leaf in `epoch`'s roster, not
		/// necessarily the current one.** A `PrivateMessage` may come from any
		/// epoch still within the retention window, and a leaf index is not stable
		/// across epochs: removing a member blanks its leaf, and the next Add fills
		/// the leftmost empty leaf (RFC 9420 §12.1.1), so a later member can come to
		/// occupy the same index. Resolving `sender` against the *current* `tree`
		/// would then bind a retained-epoch message to whoever holds that leaf now,
		/// not the member who framed it.
		///
		/// **MUST**: resolve `sender` to an identity only within `epoch`'s roster.
		/// `senderSignatureKey` is that epoch's verified signing key for this leaf —
		/// the key the framing signature was actually checked against — so key
		/// identity off it directly, or compare it to the identity you expect,
		/// rather than reading the current tree. The library does not retain
		/// past-epoch credentials, so an application that needs the credential (not
		/// just the key) must keep its own epoch → roster history.
		public let sender: MLS.LeafIndex
		/// The epoch this message was framed in and decrypted against — the epoch
		/// whose roster `sender` indexes. Also readable before `unprotect` as
		/// `PrivateMessage.epoch`; surfaced here so attribution is epoch-bound
		/// without a second lookup.
		public let epoch: UInt64
		/// The signing key the framing signature was verified against: `epoch`'s
		/// frozen `signature_key` for `sender`'s leaf. Epoch-bound identity — two
		/// members occupying one leaf index in different epochs have different keys
		/// here, so this distinguishes them where the bare leaf index cannot.
		public let senderSignatureKey: MLS.SignaturePublicKey
		public let authenticatedData: Data
		public let content: UnprotectedContent
	}

	/// Send an application message in the current epoch. Mutating: the
	/// own application ratchet advances (RFC 9420 §9's "senders MUST NOT
	/// reuse a generation"), which is also why callers must treat a
	/// `Group` value as the single sending authority — copies of a value
	/// type fork the ratchet, and the 4-byte reuse guard is the RFC's own
	/// mitigation for exactly that, not a license for it.
	///
	/// Sends as the sole local membership; `ambiguousMembership` at N ≠ 1, where
	/// `protect(as:)` names the sending membership.
	public mutating func protect(
		_ provider: any MLS.CipherSuiteProvider,
		applicationData: Data,
		authenticatedData: Data = Data(),
		sign: MLS.RFC9420.SigningClosure,
		reuseGuard: MLS.Framing.ReuseGuard,
		paddingLength: Int = 0
	) throws -> MLS.RFC9420.PrivateMessage {
		try protectContent(
			membershipIndex: try soleMembershipIndex(), provider,
			content: .application(applicationData),
			authenticatedData: authenticatedData, sign: sign,
			reuseGuard: reuseGuard, paddingLength: max(0, paddingLength)
		).message
	}

	/// `signingKey:` sugar over the closure form above (ADR 0002).
	public mutating func protect(
		_ provider: any MLS.CipherSuiteProvider,
		applicationData: Data,
		authenticatedData: Data = Data(),
		signingKey: MLS.SignatureSecretKey,
		reuseGuard: MLS.Framing.ReuseGuard,
		paddingLength: Int = 0
	) throws -> MLS.RFC9420.PrivateMessage {
		try protect(
			provider, applicationData: applicationData,
			authenticatedData: authenticatedData,
			sign: MLS.RFC9420.signingClosure(provider, signingKey),
			reuseGuard: reuseGuard,
			paddingLength: max(0, paddingLength))
	}

	/// Convenience: fresh reuse-guard bytes from the provider.
	public mutating func protect(
		_ provider: any MLS.CipherSuiteProvider,
		applicationData: Data,
		authenticatedData: Data = Data(),
		sign: MLS.RFC9420.SigningClosure,
		paddingLength: Int = 0
	) throws -> MLS.RFC9420.PrivateMessage {
		try protect(
			provider, applicationData: applicationData,
			authenticatedData: authenticatedData, sign: sign,
			reuseGuard: MLS.Framing.ReuseGuard(provider.randomBytes(4)),
			paddingLength: paddingLength)
	}

	/// `signingKey:` sugar over the closure form above (ADR 0002).
	public mutating func protect(
		_ provider: any MLS.CipherSuiteProvider,
		applicationData: Data,
		authenticatedData: Data = Data(),
		signingKey: MLS.SignatureSecretKey,
		paddingLength: Int = 0
	) throws -> MLS.RFC9420.PrivateMessage {
		try protect(
			provider, applicationData: applicationData,
			authenticatedData: authenticatedData,
			sign: MLS.RFC9420.signingClosure(provider, signingKey),
			reuseGuard: MLS.Framing.ReuseGuard(provider.randomBytes(4)),
			paddingLength: paddingLength)
	}

	/// Returns the signature alongside the sealed message — not needed by
	/// `protect`'s own callers, but `proposeUpdate` computes a `ProposalRef`
	/// over exactly this framing, and the ref must be built from the SAME
	/// signature that sealed the message, not a second one: signatures are
	/// randomized under CryptoKit (ECDSA on every curve, and Ed25519 via
	/// CryptoKit's own hedged signing) — deterministic only under
	/// swift-crypto's BoringSSL backend on Linux (RFC 8032 Ed25519) — so
	/// signing the same content twice may produce two different signatures,
	/// and a ref built from the wrong one would never match what a
	/// receiver's own `unprotect` + `ProposalStore.insert` computes.
	///
	/// Frame → sign → derive → seal (ADR 0002 S2): the signer closure runs
	/// BEFORE this membership's own send generation is derived/advanced, so a
	/// throwing app closure (a spent-out ticket pool, a declined signature)
	/// leaves the ratchet untouched — `framed`/`signPrivate` need only
	/// `secrets.groupContext`, never the derived (key, nonce, generation), so
	/// nothing downstream of `sign` depends on anything upstream of `derive`.
	mutating func protectContent(
		membershipIndex: Int,
		_ provider: any MLS.CipherSuiteProvider,
		content: MLS.RFC9420.Content,
		authenticatedData: Data,
		sign: MLS.RFC9420.SigningClosure,
		reuseGuard: MLS.Framing.ReuseGuard,
		paddingLength: Int
	) throws -> (message: MLS.RFC9420.PrivateMessage, signature: MLS.Signature) {
		let epochNumber = context.epoch
		let leaf = memberships[membershipIndex].leafIndex
		guard let secrets = core.messageSecrets[epochNumber] else {
			throw MLS.RFC9420.GroupError.messageFromUnretainedEpoch(
				epoch: epochNumber)
		}
		let isHandshake = content.contentType != .application

		let framed = MLS.RFC9420.FramedContent(
			groupID: context.groupID, epoch: epochNumber,
			sender: .member(leaf), authenticatedData: authenticatedData,
			content: content)
		// Split, rather than the one-shot `protectPrivate`, purely to keep
		// the signature: behaviorally identical to `protectPrivate`, which
		// does exactly these two calls internally.
		let (_, signature) = try MLS.RFC9420.signPrivate(
			provider, content: framed, groupContext: secrets.groupContext, sign: sign)

		// Spend this membership's own generation, seeded from and consuming the
		// shared secret tree. Deferred until after the signature is in hand: the
		// closure may throw, and a throw after this point wastes a consumed signing
		// ticket rather than a send generation — the right priority, since a
		// burned one-time key costs more than a skipped generation.
		let auth = MLS.FramedContentAuthData(signature: signature, confirmationTag: nil)
		let body = try MLS.RFC9420.PrivateMessageContent(content: content, auth: auth)
			.encode(paddingLength: 0)
		let message = MLS.RFC9420.PrivateMessage(
			try core.state.seal(
				body, as: &memberships[membershipIndex], epoch: epochNumber,
				contentType: content.contentType,
				authenticatedData: authenticatedData,
				reuseGuard: reuseGuard, paddingLength: paddingLength, provider))
		return (message, signature)
	}

	/// The commit-authoring counterpart to `protectContent`: seals a
	/// commit's `FramedContent` — already framed, signed, and
	/// transcript-chained by `committing` under the OLD epoch's
	/// `wireFormat: .privateMessage` (see `signPrivate`) — as a
	/// `PrivateMessage`, advancing the committer's own handshake ratchet
	/// exactly as `protectContent` advances it for a proposal. Takes
	/// `oldEpoch` explicitly: a commit is sent in the epoch it closes, and
	/// `committing` seals on a copy of the pre-commit group whose current epoch
	/// IS `oldEpoch` (the successor is a not-yet-applied delta).
	mutating func sealHandshakeCommit(
		membershipIndex: Int,
		_ provider: any MLS.CipherSuiteProvider,
		epoch oldEpoch: UInt64,
		framed: MLS.RFC9420.FramedContent,
		signature: MLS.Signature,
		confirmationTag: MLS.ConfirmationTag,
		reuseGuard: MLS.Framing.ReuseGuard,
		paddingLength: Int
	) throws -> MLS.RFC9420.PrivateMessage {
		// Spend the committer membership's own handshake generation in the old
		// epoch, exactly as `protectContent` spends it for a proposal.
		let auth = MLS.FramedContentAuthData(
			signature: signature, confirmationTag: confirmationTag)
		let body = try MLS.RFC9420.PrivateMessageContent(
			content: framed.content, auth: auth
		)
		.encode(paddingLength: 0)
		return MLS.RFC9420.PrivateMessage(
			try core.state.seal(
				body, as: &memberships[membershipIndex], epoch: oldEpoch,
				contentType: framed.content.contentType,
				authenticatedData: framed.authenticatedData,
				reuseGuard: reuseGuard, paddingLength: paddingLength, provider))
	}

	/// What `openPrivate` recovers from a `PrivateMessage`: the authenticated
	/// frame, the sender's leaf and `epoch`-bound verified key, and the ratchet
	/// consumption to commit — or discard, for a read-only peek.
	struct OpenedPrivate {
		let authenticated: MLS.RFC9420.AuthenticatedContent
		let senderLeaf: MLS.LeafIndex
		let epoch: UInt64
		let senderSignatureKey: MLS.SignaturePublicKey
		let pending: PendingConsumption
	}

	/// The shared private-receive core (D17 §1.1): route by
	/// group/epoch/content-type, open the sender data, refuse our own leaf,
	/// derive the message key, and open the content AEAD + framing signature —
	/// **without committing the ratchet consumption**. `mutating` only for the
	/// one-time per-leaf chain bootstrap (§9's leaf-secret fork into the handshake
	/// and application ratchets); the generation consumption is
	/// returned as `pending` for the caller to `commitConsumption` (the
	/// consuming entries) or discard (`peeking`). A failed decrypt leaves every
	/// ratchet exactly where it was.
	mutating func openPrivate(
		_ provider: any MLS.CipherSuiteProvider,
		_ message: MLS.RFC9420.PrivateMessage
	) throws -> OpenedPrivate {
		let opened = try core.state.openPrivate(
			MLS.GroupEngine.PrivateEnvelope(message),
			localLeaves: memberships.map(\.leafIndex), provider
		) {
			try MLS.RFC9420.PrivateMessageContent.decodeBody(
				from: &$0, contentType: message.contentType)
		}
		let authenticated = try MLS.RFC9420.authenticate(
			provider, opened.body, of: message, senderData: opened.senderData,
			groupContext: opened.groupContext,
			// The verified key IS the returned key, by construction: verification
			// uses the exact key surfaced on `Unprotected`, so the vouched-for key
			// and the one that authenticated the frame cannot decouple.
			verificationKey: opened.senderSignatureKey)
		return OpenedPrivate(
			authenticated: authenticated, senderLeaf: opened.senderData.leafIndex,
			epoch: message.epoch, senderSignatureKey: opened.senderSignatureKey,
			pending: opened.pending)
	}

	/// Build the `Unprotected` view of an opened frame (D17). `authenticatedData`
	/// comes from the wire message; the epoch-bound `sender`/`senderSignatureKey`
	/// come from `opened`.
	static func makeUnprotected(
		_ opened: OpenedPrivate, authenticatedData: Data
	) -> Unprotected {
		let content: UnprotectedContent
		switch opened.authenticated.content.content {
		case .application(let data):
			content = .application(data)
		case .proposal:
			content = .proposal(
				MLS.RFC9420.VerifiedProposal(verified: opened.authenticated))
		case .commit:
			content = .commit(opened.authenticated)
		}
		return Unprotected(
			sender: opened.senderLeaf, epoch: opened.epoch,
			senderSignatureKey: opened.senderSignatureKey,
			authenticatedData: authenticatedData, content: content)
	}

	/// Receive a `PrivateMessage` as a transition (D17 §1.1). Decrypting a
	/// private message advances a ratchet — a consumption §9.2 requires be
	/// deleted — so this is a `Transition`: the `group` is the post-consumption
	/// live state to adopt (and persist), the `output` is the decrypted
	/// `Unprotected`. For a commit or proposal, route to `validating(commit:)` /
	/// `verifying(proposal:)` to also get the delta / `VerifiedProposal`; this
	/// entry decrypts every content type but hands the commit back as inspection
	/// data (M5 — `.commit` is not applicable). A failed decrypt returns nothing
	/// and consumes nothing.
	public func unprotecting(
		_ provider: any MLS.CipherSuiteProvider,
		_ message: MLS.RFC9420.PrivateMessage
	) throws -> MLS.RFC9420.Transition<Unprotected> {
		var group = self
		let opened = try group.openPrivate(provider, message)
		group.commitConsumption(opened.pending)
		return MLS.RFC9420.Transition(
			group: group,
			output: Self.makeUnprotected(
				opened, authenticatedData: message.authenticatedData))
	}

	/// Read-only decrypt (#31): recover a `PrivateMessage`'s content **without**
	/// advancing any ratchet — nothing to adopt, so it returns a plain
	/// `Unprotected`, never a `Transition`. Application content only: a handshake
	/// is refused (`wrongContentType`), so a peek can never yield an applicable
	/// commit (M5). The consumption the decrypt would make is discarded, so the
	/// same generation still opens for real via `unprotecting` afterward.
	public func peeking(
		_ provider: any MLS.CipherSuiteProvider,
		_ message: MLS.RFC9420.PrivateMessage
	) throws -> Unprotected {
		guard message.contentType == .application else {
			throw MLS.RFC9420.GroupError.wrongContentType(message.contentType)
		}
		var group = self  // consumption + bootstrap land here and are discarded
		let opened = try group.openPrivate(provider, message)
		return Self.makeUnprotected(
			opened, authenticatedData: message.authenticatedData)
	}

	/// Mutating convenience over `unprotecting` for the application-message receive
	/// hot path: it adopts the transition's post-consumption `group` into `self`
	/// and returns the decrypted content in one step. It has none of the
	/// deferred-apply / pending shape a handshake receive carries — the ratchet
	/// consumption is applied in place — so its only obligation is the one every
	/// mutating operation carries: persist the mutated group before acting on the
	/// plaintext (spec/snapshot.md §6), exactly as `protect` does on the send side.
	/// `unprotecting` is the two-step form for a caller that must interpose that
	/// persist explicitly.
	@discardableResult
	public mutating func unprotect(
		_ provider: any MLS.CipherSuiteProvider,
		message: MLS.RFC9420.PrivateMessage
	) throws -> Unprotected {
		let transition = try unprotecting(provider, message)
		self = transition.group
		return transition.output
	}
}
