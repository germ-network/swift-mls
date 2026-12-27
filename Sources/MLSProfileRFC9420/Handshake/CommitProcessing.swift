import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSGroupEngine
import MLSKeySchedule
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes

extension MLS.RFC9420 {
	/// A commit whose framing has been authenticated — the capability the
	/// commit-processing core (`validatedDelta`) requires, so an unauthenticated
	/// frame cannot be turned into an epoch delta. Minted only two ways, both of
	/// which check the framing signature (and, for public framing, the
	/// membership tag) against the sender's current leaf key: `validating` for a
	/// `PublicMessage`, and `validate(decryptingCommit:)` for a `PrivateMessage`
	/// (D17 §2.1, M-1).
	///
	/// The commit path's analogue of `VerifiedProposal`, and for the same
	/// reason: an `AuthenticatedContent` is plain wire data — publicly
	/// constructible and `MLSDecodable` — so requiring *that type* would not
	/// prove verification. This type's `init` is not `public`, so a caller
	/// cannot fabricate one from raw bytes. **Do not make it
	/// `Decodable`/`MLSCodable`** — a synthesized `init(from:)` is a public,
	/// byte-level constructor with no verification, which reopens the gate.
	struct VerifiedCommit: ~Copyable {
		/// The authenticated frame. Not `public`: exposing the raw
		/// `AuthenticatedContent` would let a caller extract and re-wrap it.
		let content: AuthenticatedContent
		init(verified content: AuthenticatedContent) { self.content = content }
	}
}

private struct MissingProposals: Error {
	let references: Set<MLS.HashReference>
}

extension MLS.RFC9420.Group {
	/// A by-reference proposal must have been framed in the group and epoch of
	/// the commit referencing it. Proposals are epoch-scoped (RFC 9420 §12.4:
	/// a proposal resent in a later epoch is updated to reflect it), and a
	/// `StoredProposal`'s `sender` leaf index only names the right member within
	/// its own epoch — a later epoch may have reused that leaf. Checked at
	/// resolution so a stale (or foreign-group) reference can't be applied even
	/// from a store a caller carried across epochs.
	func requireCurrentContext(_ stored: MLS.RFC9420.StoredProposal) throws {
		guard stored.groupID == context.groupID else {
			throw MLS.RFC9420.GroupError.wrongGroup
		}
		guard stored.epoch == context.epoch else {
			throw MLS.RFC9420.GroupError.referencedProposalWrongEpoch(
				expected: context.epoch, actual: stored.epoch)
		}
	}

	/// Authenticates a `PublicMessage`-framed **proposal** before it enters `ProposalStore`
	///
	/// The proposal-side counterpart to `validating(commit:)`, implementing the
	/// checks in RFC 9420 §6.1 and §6.2.
	/// This authenticates only the framing, the caller must verify
	/// the sender's credential binds the signature key
	/// (and if it replaces one, is a valid successor) with the AS.
	public func verifying(
		_ provider: any MLS.CipherSuiteProvider,
		proposal message: MLS.RFC9420.PublicMessage
	) throws -> MLS.RFC9420.VerifiedProposal {
		guard message.content.epoch == context.epoch else {
			throw MLS.RFC9420.GroupError.wrongEpoch(
				expected: context.epoch, actual: message.content.epoch)
		}
		guard message.content.groupID == context.groupID else {
			throw MLS.RFC9420.GroupError.wrongGroup
		}
		guard case .proposal = message.content.content else {
			throw MLS.RFC9420.GroupError.notAProposal
		}
		guard case .member(let senderIndex) = message.content.sender else {
			throw MLS.RFC9420.GroupError.unsupportedSender
		}
		guard let senderLeafRecord = tree.leaf(at: senderIndex) else {
			throw MLS.RFC9420.GroupError.blankSenderLeaf
		}
		let senderLeaf = try MLS.RFC9420.LeafNode(mlsEncoded: senderLeafRecord.encoded)
		guard
			try MLS.RFC9420.verifyPublic(
				provider, message: message, groupContext: context,
				verificationKey: senderLeaf.signatureKey,
				membershipKey: epoch.membershipKey)
		else {
			throw MLS.CryptoError.signatureVerificationFailed
		}
		return MLS.RFC9420.VerifiedProposal(
			verified: MLS.RFC9420.AuthenticatedContent(
				wireFormat: .publicMessage, content: message.content,
				auth: message.auth))
	}

	/// Verify the framing of a `PrivateMessage`-framed proposal
	///
	/// The private-framing counterpart of `verifying(proposal: PublicMessage)`.
	/// This decryption consumes the sender's handshake generation, mutating
	/// the group in place.
	///
	/// Returns a `VerifiedProposal` ready for `ProposalStore.insert`.
	/// This doesn't verify beyond the framing, which happens later
	/// at commit time.
	public mutating func verify(
		_ provider: any MLS.CipherSuiteProvider,
		decryptingProposal message: MLS.RFC9420.PrivateMessage
	) throws -> MLS.RFC9420.VerifiedProposal {
		guard message.contentType == .proposal else {
			throw MLS.RFC9420.GroupError.wrongContentType(message.contentType)
		}
		let opened = try openPrivate(provider, message)
		return MLS.RFC9420.VerifiedProposal(verified: opened.authenticated)
	}

	/// D17 step 1 (validate) for a `PublicMessage`-framed commit: run RFC 9420
	/// §12.4.2's first framing checks — epoch match, then the membership MAC and
	/// FramedContent signature (§12.4.2's first three bullets) — and derive the
	/// epoch DELTA WITHOUT advancing. Public framing consumes no key, so nothing
	/// is persisted at validation (D17 §1.1). Adjudicate `pending.effects`, then
	/// `pending.apply(onto:)` the group you kept operating on.
	///
	/// **Never mutates `self`** — it returns a `PendingCommit`, and every state
	/// change is deferred to `apply(onto:)`, so a failure anywhere below leaves
	/// the caller's group exactly as it was (§12.4.2: "if the above checks are
	/// successful, consider the new GroupContext as the current state").
	///
	/// `psk` resolves *external* PSK ids. Resumption ids are resolved from
	/// this group's own retained per-epoch history and never reach the
	/// closure.
	///
	/// `lifetimeCheck` opts into §7.3's RECOMMENDED receive-side check of each
	/// Add's KeyPackage leaf (see `LifetimeCheck`). The default `.unchecked`
	/// accepts leaves that expired in transit.
	public func validating(
		_ provider: any MLS.CipherSuiteProvider,
		commit message: MLS.RFC9420.PublicMessage,
		proposals: MLS.RFC9420.ProposalStore,
		psk: (MLS.RFC9420.PreSharedKeyIdentifier) throws -> SecretBytes?,
		lifetimeCheck: MLS.RFC9420.LifetimeCheck = .unchecked
	) throws -> MLS.RFC9420.PendingCommit {
		guard message.content.epoch == context.epoch else {
			throw MLS.RFC9420.GroupError.wrongEpoch(
				expected: context.epoch, actual: message.content.epoch)
		}
		guard message.content.groupID == context.groupID else {
			throw MLS.RFC9420.GroupError.wrongGroup
		}
		// Cheapest framing rejection, before any crypto -- also keeps this
		// error ahead of `verifyPublic`, which refuses application content
		// in a PublicMessage with a different error.
		guard case .commit = message.content.content else {
			throw MLS.RFC9420.GroupError.notACommit
		}
		guard case .member(let senderIndex) = message.content.sender else {
			throw MLS.RFC9420.GroupError.unsupportedSender
		}
		guard let senderLeafRecord = tree.leaf(at: senderIndex) else {
			throw MLS.RFC9420.GroupError.blankSenderLeaf
		}
		let senderLeaf = try MLS.RFC9420.LeafNode(mlsEncoded: senderLeafRecord.encoded)
		guard
			try MLS.RFC9420.verifyPublic(
				provider, message: message, groupContext: context,
				verificationKey: senderLeaf.signatureKey,
				membershipKey: epoch.membershipKey)
		else {
			throw MLS.CryptoError.signatureVerificationFailed
		}
		do {
			return try validatedDelta(
				provider,
				commit: MLS.RFC9420.VerifiedCommit(
					verified: MLS.RFC9420.AuthenticatedContent(
						wireFormat: .publicMessage,
						content: message.content,
						auth: message.auth)),
				proposals: proposals, psk: psk, lifetimeCheck: lifetimeCheck)
		} catch is MissingProposals {
			throw MLS.RFC9420.GroupError.unknownProposalReference
		}
	}

	/// Decrypts and validates a `PrivateMessage`-framed commit
	///
	/// The decryption mutates the group in place to consume the private message generation
	/// If this throws, nothing was spent.
	///
	/// For now, save the group once you're finished with the message: either after
	/// applying the commit, or after deciding not to.
	///
	/// `psk` runs while this group is being modified, so it must not access the
	/// group. Look up anything it needs from the group before the call.
	public mutating func validate(
		_ provider: any MLS.CipherSuiteProvider,
		decryptingCommit message: MLS.RFC9420.PrivateMessage,
		proposals: MLS.RFC9420.ProposalStore,
		psk: (MLS.RFC9420.PreSharedKeyIdentifier) throws -> SecretBytes?,
		lifetimeCheck: MLS.RFC9420.LifetimeCheck = .unchecked
	) throws -> MLS.RFC9420.CommitValidation {
		// Refuse a non-commit before decrypting (content type is in the cleartext
		// header), so this throws with nothing consumed.
		guard message.contentType == .commit else {
			throw MLS.RFC9420.GroupError.wrongContentType(message.contentType)
		}
		let opened = try openPrivate(provider, message)
		// Opened and verified: the generation is spent. Never throw past this point.
		return commitOutcome(
			provider, content: opened.authenticated, sender: opened.senderLeaf,
			proposals: proposals, psk: psk, lifetimeCheck: lifetimeCheck)
	}

	public func validating(
		_ provider: any MLS.CipherSuiteProvider,
		held commit: MLS.RFC9420.UnresolvedCommit,
		proposals: MLS.RFC9420.ProposalStore,
		psk: (MLS.RFC9420.PreSharedKeyIdentifier) throws -> SecretBytes?
	) throws -> MLS.RFC9420.CommitValidation {
		guard commit.epoch == context.epoch else {
			throw MLS.RFC9420.GroupError.wrongEpoch(
				expected: context.epoch, actual: commit.epoch)
		}
		guard commit.content.content.groupID == context.groupID else {
			throw MLS.RFC9420.GroupError.wrongGroup
		}
		guard commit.base == context else {
			throw MLS.RFC9420.GroupError.staleBase
		}
		return commitOutcome(
			provider, content: commit.content, sender: commit.sender,
			proposals: proposals, psk: psk, lifetimeCheck: commit.lifetimeCheck)
	}

	func commitOutcome(
		_ provider: any MLS.CipherSuiteProvider,
		content: MLS.RFC9420.AuthenticatedContent, sender: MLS.LeafIndex,
		proposals: MLS.RFC9420.ProposalStore,
		psk: (MLS.RFC9420.PreSharedKeyIdentifier) throws -> SecretBytes?,
		lifetimeCheck: MLS.RFC9420.LifetimeCheck
	) -> MLS.RFC9420.CommitValidation {
		var resolution = MLS.PreSharedKeyResolution()
		func held(_ missing: Set<MLS.HashReference>) -> MLS.RFC9420.CommitValidation {
			.unresolved(
				MLS.RFC9420.UnresolvedCommit(
					missingProposals: missing,
					preSharedKeyFailures: resolution.failures, sender: sender,
					content: content, base: context,
					lifetimeCheck: lifetimeCheck))
		}
		do {
			return .pending(
				try validatedDelta(
					provider,
					commit: MLS.RFC9420.VerifiedCommit(verified: content),
					proposals: proposals,
					psk: { try resolution.resolve($0, with: psk) },
					lifetimeCheck: lifetimeCheck))
		} catch let error as MissingProposals {
			return held(error.references)
		} catch {
			guard resolution.failures.isEmpty else { return held([]) }
			return .rejected(
				MLS.RFC9420.CommitRejection(
					sender: sender, epoch: content.content.epoch, reason: error)
			)
		}
	}

	/// The core of commit processing, on an *already authenticated* frame,
	/// as specified in RFC 9420 §12.4.2 from the proposal-validation bullet onward
	///
	/// Input:
	/// A `PublicMessage`-framed commit after checking its membership MAC and framing signature,
	/// or a `PrivateMessage`-framed commit after checking its AEAD and signature.
	///
	/// This produces an epoch **delta** rather than the successor `Group`.
	/// `apply(onto:)` can compose the result onto a live group.
	///
	/// The API reaches this internal method through `validating(commit:)` and
	/// `validate(decryptingCommit:)`.
	func validatedDelta(
		_ provider: any MLS.CipherSuiteProvider,
		commit verified: consuming MLS.RFC9420.VerifiedCommit,
		proposals: MLS.RFC9420.ProposalStore,
		psk: (MLS.RFC9420.PreSharedKeyIdentifier) throws -> SecretBytes?,
		lifetimeCheck: MLS.RFC9420.LifetimeCheck = .unchecked
	) throws -> MLS.RFC9420.PendingCommit {
		let message = verified.content
		guard message.content.epoch == context.epoch else {
			throw MLS.RFC9420.GroupError.wrongEpoch(
				expected: context.epoch, actual: message.content.epoch)
		}
		guard message.content.groupID == context.groupID else {
			throw MLS.RFC9420.GroupError.wrongGroup
		}
		guard case .commit(let commit) = message.content.content else {
			throw MLS.RFC9420.GroupError.notACommit
		}
		guard case .member(let senderIndex) = message.content.sender else {
			throw MLS.RFC9420.GroupError.unsupportedSender
		}
		guard tree.leaf(at: senderIndex) != nil else {
			throw MLS.RFC9420.GroupError.blankSenderLeaf
		}

		// Extract frame-bound transcript bytes and confirmation tag before
		// delegating validation and epoch derivation to the group engine.
		let signedContent = MLS.Framing.SignedContent(
			protocolVersion: .mls10, wireFormat: message.wireFormat,
			encodedContent: try message.content.mlsEncoded(),
			encodedGroupContext: nil)
		guard let signature = message.auth.signature else {
			throw MLS.FramingError.signatureRequired
		}
		var signatureWriter = MLS.Writer()
		try signatureWriter.encode(signature)
		let confirmedTranscriptHashInput = try signedContent.confirmedTranscriptHashInput(
			encodedSignature: Data(signatureWriter.bytes))
		guard let confirmationTag = message.auth.confirmationTag else {
			throw MLS.FramingError.confirmationTagMissing
		}

		// Resolve the proposal list in list order. An unresolvable reference
		// is an error, never a skip -- applying a commit with a shorter list
		// than its sender used would silently diverge state.
		var resolved: [MLS.RFC9420.StoredProposal] = []
		var missing: Set<MLS.HashReference> = []
		for entry in commit.proposals {
			switch entry {
			case .proposal(let proposal):
				// Inline (by-value): framed in this commit, so this epoch.
				resolved.append(
					.init(
						proposal: proposal, sender: message.content.sender,
						epoch: context.epoch, groupID: context.groupID))
			case .reference(let ref):
				guard let stored = proposals[ref] else {
					missing.insert(ref)
					continue
				}
				try requireCurrentContext(stored)
				resolved.append(stored)
			}
		}
		guard missing.isEmpty else { throw MissingProposals(references: missing) }

		let enginePath = commit.path.map { path in
			(
				leaf: path.leafNode,
				nodes: path.nodes.map {
					(
						node: $0.pathNode,
						publicKey: Optional($0.pathNode.encryptionKey)
					)
				}
			)
		}
		let input = MLS.GroupEngine.CommitInput<MLS.RFC9420.EngineProjection>(
			committer: senderIndex,
			proposals: resolved.map { ($0.proposal, $0.sender) },
			path: enginePath,
			confirmedTranscriptHashInput: confirmedTranscriptHashInput,
			confirmationTag: confirmationTag,
			migratedUpdateSecrets: Self.migratedUpdateSecrets(resolved))
		let validated = try core.state.validatedCommit(
			input, memberships: [membership],
			psk: psk,
			currentTime: lifetimeCheck.unixSeconds, provider: provider)
		return MLS.RFC9420.PendingCommit(
			validated,
			opened: message.wireFormat == .privateMessage
				? MLS.RFC9420.OpenedCommit(
					content: message, lifetimeCheck: lifetimeCheck)
				: nil)
	}

	/// The current, pre-commit roster's capabilities and credential types:
	/// the engine's roster over this group's tree. Shared by
	/// `validateProposalList` and, `@_spi(Migration)`, by
	/// `Group.insertMigratedOwnUpdate`'s §7.3 check, which takes its
	/// required capabilities from `context.extensions` where receive takes
	/// them from `provisionalExtensions` (post any GroupContextExtensions
	/// proposal in the SAME resolved list).
	func currentMemberRoster() -> (
		byLeaf: [MLS.LeafIndex: MLS.RFC9420.Capabilities],
		credentialTypes: Set<MLS.RFC9420.CredentialType>
	) {
		MLS.RFC9420.EngineProjection.memberRoster(of: core.state.memberViews)
	}

	/// Resolved Updates that carry a migration-supplied leaf secret
	/// (`@_spi(Migration) Group.insertMigratedOwnUpdate`), keyed by the
	/// leaf's OWN new encryption key — the fallback the engine's sibling decap
	/// reaches for when no group-held `pendingUpdate` entry covers the leaf a
	/// commit installs. Safe to key by public key alone: `applyProposals`'s
	/// own post-application sweep (`MLS.TreeKEM.TreeError.duplicateEncryptionKey`)
	/// already rejected any commit whose resulting tree has two leaves
	/// sharing an encryption key, before either caller below ever reaches
	/// this — and an Update proposal only ever replaces its own sender's
	/// leaf besides, so a match here is already scoped to the right
	/// membership. Shared by `validatedDelta` (receive) and `commit`
	/// (send, for a SIBLING local membership's Update the committer folds).
	static func migratedUpdateSecrets(
		_ resolved: [MLS.RFC9420.StoredProposal]
	) -> [MLS.HpkePublicKey: MLS.HpkeSecretKey] {
		Dictionary(
			resolved.compactMap { stored -> (MLS.HpkePublicKey, MLS.HpkeSecretKey)? in
				guard case .update(let leafNode) = stored.proposal,
					let secret = stored.migratedLeafSecret
				else { return nil }
				return (leafNode.encryptionKey, secret)
			}, uniquingKeysWith: { first, _ in first })
	}
}
