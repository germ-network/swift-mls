import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSGroupEngine
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import SecretBytes

extension MLS.Slim.Group {
	/// Processes a commit. Cheap authenticity checks run first: group and
	/// epoch, then the membership tag of a public commit or the AEAD of a
	/// private one (and its inline signature, when present). Then -01 §9.5:
	/// resolve the references (path HPKE keys optional), decide that the
	/// framing signature is absent exactly when -01 §9.4 applies, verify the
	/// framing signature, or for a single-signature commit the path leaf and
	/// its OuterUpdateHash, validate the proposals, decrypt this member's path
	/// secret, check the derived keys against the path's references, and
	/// verify the confirmation tag.
	///
	/// - A public commit with an unresolvable reference throws
	///   ``MLS/Slim/UnresolvedReferences``; resubmit it with more objects.
	/// - A private commit with an unresolvable reference returns
	///   `.unresolved`: its key is spent, so retry with
	///   ``validating(_:held:carrier:verifiedProposals:psk:lifetimeCheck:)``.
	///   The ciphertext this member decrypts is located only after the
	///   proposals apply, so a missing ciphertext is reported in a later round
	///   than other missing objects.
	/// - A message that is not a commit throws `notACommit`; a message that is
	///   not authentic for this group's epoch throws.
	/// - A private commit that fails validation after it opened, including an
	///   invalid reference or an unknown or stale referenced proposal, returns
	///   `.rejected`. A public commit throws for those resolution errors and
	///   returns `.rejected` only when the proposals or the path fail
	///   validation.
	///
	/// `verifiedProposals` supplies the proposals the commit names by
	/// reference; one framed in another group or epoch fails with
	/// `referencedProposalWrongEpoch` or `wrongGroup`. The
	/// group's post-commit check, if any, runs after the confirmation tag
	/// verifies, on this entry and on the held retry.
	public func validating(
		_ provider: any MLS.CipherSuiteProvider,
		commit message: MLS.Slim.Message,
		carrier: MLS.Slim.LargeObjectCarrier = .init(),
		verifiedProposals: [MLS.Slim.VerifiedProposal] = [],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil },
		lifetimeCheck: MLS.LifetimeCheck
	) throws -> MLS.Slim.Transition<MLS.Slim.CommitValidation> {
		switch message {
		case .publicMessage(let message):
			let frame = try publicFrame(provider, message, expecting: .commit)
			return MLS.Slim.Transition(
				group: self,
				output: try commitOutcome(
					provider, frame, carrier: carrier,
					verifiedProposals: verifiedProposals, psk: psk,
					lifetimeCheck: lifetimeCheck, verifying: message))
		case .privateMessage(let message):
			let (group, frame) = try privateFrame(provider, message, expecting: .commit)
			return MLS.Slim.Transition(
				group: group,
				output: group.privateCommitOutcome(
					provider, frame, carrier: carrier,
					verifiedProposals: verifiedProposals, psk: psk,
					lifetimeCheck: lifetimeCheck))
		default:
			throw MLS.GroupError.notACommit
		}
	}

	/// Retries a private commit that returned `.unresolved`, with a carrier
	/// holding the missing objects. Its key was spent when it opened, so
	/// nothing is spent here and there is no group to adopt. An inline framing
	/// signature was verified when it opened; a commit without one is
	/// authenticated by the retry, as it would be by the first attempt. Throws
	/// `wrongGroup` or `wrongEpoch` when `message` was opened in another group
	/// or epoch than `self`'s, and `notACommit` for a held proposal, before
	/// resolving anything.
	public func validating(
		_ provider: any MLS.CipherSuiteProvider,
		held message: MLS.Slim.UnresolvedMessage,
		carrier: MLS.Slim.LargeObjectCarrier,
		verifiedProposals: [MLS.Slim.VerifiedProposal] = [],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil },
		lifetimeCheck: MLS.LifetimeCheck
	) throws -> MLS.Slim.CommitValidation {
		try requireCurrent(message)
		guard case .commit = message.frame.content.content.content else {
			throw MLS.GroupError.notACommit
		}
		return privateCommitOutcome(
			provider, message.frame, carrier: carrier,
			verifiedProposals: verifiedProposals, psk: psk,
			lifetimeCheck: lifetimeCheck)
	}

	/// Verifies a proposal message and resolves what it references, for a
	/// later commit by reference. A private proposal spends a generation once
	/// it opens, whether it verifies, returns `.unresolved` or is `.rejected`
	/// (an invalid reference, for example), so adopt the returned group. A
	/// public proposal spends nothing: it throws
	/// ``MLS/Slim/UnresolvedReferences`` for unresolved references and the
	/// resolution or verification error otherwise. A message
	/// that is not a proposal throws `notAProposal`. Whether the proposal is
	/// valid to commit is decided when a commit names it.
	public func verifying(
		_ provider: any MLS.CipherSuiteProvider,
		proposal message: MLS.Slim.Message,
		carrier: MLS.Slim.LargeObjectCarrier = .init()
	) throws -> MLS.Slim.Transition<MLS.Slim.ProposalVerification> {
		switch message {
		case .publicMessage(let message):
			let frame = try publicFrame(provider, message, expecting: .proposal)
			return MLS.Slim.Transition(
				group: self,
				output: try proposalOutcome(
					provider, frame, carrier: carrier, verifying: message))
		case .privateMessage(let message):
			let (group, frame) = try privateFrame(
				provider, message, expecting: .proposal)
			return MLS.Slim.Transition(
				group: group,
				output: group.privateProposalOutcome(
					provider, frame, carrier: carrier))
		default:
			throw MLS.GroupError.notAProposal
		}
	}

	/// Retries a private proposal that returned `.unresolved`. Throws
	/// `wrongGroup` or `wrongEpoch` for a message opened in another group or
	/// epoch, and `notAProposal` for a held commit, before resolving anything.
	/// A proposal that resolves but fails verification returns `.rejected`.
	public func verifying(
		_ provider: any MLS.CipherSuiteProvider,
		held message: MLS.Slim.UnresolvedMessage,
		carrier: MLS.Slim.LargeObjectCarrier
	) throws -> MLS.Slim.ProposalVerification {
		try requireCurrent(message)
		guard case .proposal = message.frame.content.content.content else {
			throw MLS.GroupError.notAProposal
		}
		return privateProposalOutcome(provider, message.frame, carrier: carrier)
	}

	/// Decrypts and verifies an application message. Throws
	/// `wrongContentType` for a proposal or commit; route those to
	/// ``verifying(_:proposal:carrier:)`` and
	/// ``validating(_:commit:carrier:verifiedProposals:psk:lifetimeCheck:)``.
	public func unprotecting(
		_ provider: any MLS.CipherSuiteProvider,
		_ message: MLS.PrivateMessage
	) throws -> MLS.Slim.Transition<MLS.Slim.Unprotected> {
		guard message.contentType == .application else {
			throw MLS.GroupError.wrongContentType(message.contentType)
		}
		let (group, frame) = try openedFrame(provider, message)
		guard case .application(let data) = frame.content.content.content else {
			throw MLS.GroupError.wrongContentType(message.contentType)
		}
		return MLS.Slim.Transition(
			group: group,
			output: MLS.Slim.Unprotected(
				sender: frame.sender, epoch: message.epoch,
				senderSignatureKey: frame.signatureKey,
				authenticatedData: message.authenticatedData, applicationData: data)
		)
	}

	/// ``unprotecting(_:_:)`` adopted in place.
	@discardableResult
	public mutating func unprotect(
		_ provider: any MLS.CipherSuiteProvider,
		message: MLS.PrivateMessage
	) throws -> MLS.Slim.Unprotected {
		let transition = try unprotecting(provider, message)
		self = transition.group
		return transition.output
	}
}

/// Receiving private and public messages: the framing checks, then resolution.
extension MLS.Slim.Group {
	/// A message that opened for this group's epoch. Its framing signature,
	/// when present, verified under the sender's key; a commit without one is
	/// authenticated only by ``commitOutcome``.
	struct Frame {
		let content: MLS.Slim.AuthenticatedContent
		let sender: MLS.LeafIndex
		/// The sender's signature key for the message's epoch.
		let signatureKey: MLS.SignaturePublicKey
	}

	func requireCurrent(_ held: MLS.Slim.UnresolvedMessage) throws {
		guard held.epoch == context.epoch else {
			throw MLS.GroupError.wrongEpoch(expected: context.epoch, actual: held.epoch)
		}
		guard held.frame.content.content.groupID == context.groupID else {
			throw MLS.GroupError.wrongGroup
		}
	}

	private static func notThe(_ kind: MLS.ContentType) -> MLS.GroupError {
		kind == .commit ? .notACommit : .notAProposal
	}

	/// Group, epoch, content type, member sender and membership tag, in that
	/// order, before any resolution.
	func publicFrame(
		_ provider: any MLS.CipherSuiteProvider, _ message: MLS.Slim.PublicMessage,
		expecting kind: MLS.ContentType
	) throws -> Frame {
		let framed = message.content
		guard framed.epoch == context.epoch else {
			throw MLS.GroupError.wrongEpoch(
				expected: context.epoch, actual: framed.epoch)
		}
		guard framed.groupID == context.groupID else { throw MLS.GroupError.wrongGroup }
		guard framed.content.contentType == kind else { throw Self.notThe(kind) }
		guard case .member(let sender) = framed.sender else {
			throw MLS.GroupError.unsupportedSender
		}
		guard let view = core.memberViews[sender] else {
			throw MLS.GroupError.blankSenderLeaf
		}
		guard let tag = message.membershipTag else {
			throw MLS.FramingError.membershipTagMissing
		}
		var authWriter = MLS.Writer()
		try message.auth.encode(contentType: kind, in: .clear, to: &authWriter)
		guard
			try MLS.Framing.membershipTag(
				provider, membershipKey: core.epoch.membershipKey,
				signedContent: try framed.signedContent(
					wireFormat: MLS.Slim.Envelope.clear.wireFormat,
					groupContext: context),
				encodedAuthData: Data(authWriter.bytes)) == tag
		else { throw MLS.FramingError.membershipTagMismatch }
		return Frame(
			content: MLS.Slim.AuthenticatedContent(
				wireFormat: MLS.Slim.Envelope.clear.wireFormat, content: framed,
				auth: message.auth),
			sender: sender, signatureKey: view.signatureKey)
	}

	/// Group, epoch and content type, then the AEAD and the inline framing
	/// signature, if present. Returns the group with the opened key's generation spent.
	func privateFrame(
		_ provider: any MLS.CipherSuiteProvider, _ message: MLS.PrivateMessage,
		expecting kind: MLS.ContentType
	) throws -> (group: Self, frame: Frame) {
		guard message.epoch == context.epoch else {
			throw MLS.GroupError.wrongEpoch(
				expected: context.epoch, actual: message.epoch)
		}
		guard message.contentType == kind else { throw Self.notThe(kind) }
		return try openedFrame(provider, message)
	}

	/// The AEAD and the inline framing signature, if present, of `message`, which may be
	/// from a retained earlier epoch. Returns the group with the opened key's
	/// generation spent.
	func openedFrame(
		_ provider: any MLS.CipherSuiteProvider, _ message: MLS.PrivateMessage
	) throws -> (group: Self, frame: Frame) {
		var group = self
		let opened = try group.core.openPrivate(
			message, localLeaves: [membership.leafIndex], provider
		) { reader in
			try MLS.Slim.PrivateMessageContent.decode(
				Data(try reader.readBytes(reader.bytesRemaining)),
				contentType: message.contentType)
		}
		let framed = MLS.Slim.FramedContent(
			groupID: message.groupID, epoch: message.epoch,
			sender: .member(opened.senderData.leafIndex),
			authenticatedData: message.authenticatedData, content: opened.body.content)
		let wireFormat = MLS.Slim.Envelope.encrypted.wireFormat
		if let framingSignature = opened.body.auth.signature {
			guard case .signature(let signature) = framingSignature,
				try MLS.verifyWithLabel(
					provider, publicKey: opened.senderSignatureKey,
					label: "FramedContentTBS",
					content: try framed.signedContent(
						wireFormat: wireFormat,
						groupContext: opened.groupContext
					).toBeSigned(), signature: signature.data)
			else { throw MLS.CryptoError.signatureVerificationFailed }
		}
		group.core.commitConsumption(opened.pending)
		return (
			group,
			Frame(
				content: MLS.Slim.AuthenticatedContent(
					wireFormat: wireFormat, content: framed,
					auth: opened.body.auth),
				sender: opened.senderData.leafIndex,
				signatureKey: opened.senderSignatureKey)
		)
	}

	/// The outcome of a private commit whose key is spent: nothing throws.
	func privateCommitOutcome(
		_ provider: any MLS.CipherSuiteProvider, _ frame: Frame,
		carrier: MLS.Slim.LargeObjectCarrier,
		verifiedProposals: [MLS.Slim.VerifiedProposal],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes?,
		lifetimeCheck: MLS.LifetimeCheck
	) -> MLS.Slim.CommitValidation {
		do {
			return try commitOutcome(
				provider, frame, carrier: carrier,
				verifiedProposals: verifiedProposals,
				psk: psk, lifetimeCheck: lifetimeCheck, verifying: nil)
		} catch let error as MLS.Slim.UnresolvedReferences {
			return .unresolved(
				MLS.Slim.UnresolvedMessage(
					missing: error.missing, frame: frame))
		} catch {
			return .rejected(
				MLS.CommitRejection(
					sender: frame.sender, epoch: frame.content.content.epoch,
					reason: error))
		}
	}

	/// -01 §9.5 on a commit that opened: resolve (path HPKE keys and
	/// ciphertexts optional), authenticate it (a public commit's referenced
	/// signature, or a single-signature commit's path leaf and OuterUpdateHash),
	/// then validate and derive the next epoch. Throws
	/// ``MLS/Slim/UnresolvedReferences`` for anything unresolved, and the
	/// resolution and signature errors; an engine failure is `.rejected`.
	/// `publicMessage` is the public message whose signature_ref to verify.
	func commitOutcome(
		_ provider: any MLS.CipherSuiteProvider, _ frame: Frame,
		carrier: MLS.Slim.LargeObjectCarrier,
		verifiedProposals: [MLS.Slim.VerifiedProposal],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes?,
		lifetimeCheck: MLS.LifetimeCheck, verifying publicMessage: MLS.Slim.PublicMessage?
	) throws -> MLS.Slim.CommitValidation {
		typealias Slim = MLS.Slim
		guard case .commit(let commit) = frame.content.content.content else {
			throw MLS.GroupError.notACommit
		}
		guard let confirmationTag = frame.content.auth.confirmationTag else {
			throw MLS.FramingError.confirmationTagMissing
		}
		let resolver = try resolver(carrier: carrier, using: provider)
		var missing: Set<Slim.ReferenceID> = []
		func resolving<Value>(_ body: () throws -> Value) throws -> Value? {
			do { return try body() } catch let error as Slim.UnresolvedReferences {
				missing.formUnion(error.missing)
				return nil
			}
		}

		let resolved = try resolving {
			try resolvedProposals(
				commit.proposals, sender: frame.sender,
				verifiedProposals: verifiedProposals, from: resolver,
				using: provider)
		}
		let pathLeafOrNone = try resolving {
			try commit.path.map {
				try Slim.ResolvedLeafNode(
					resolving: $0.leafNode, from: resolver, using: provider,
					authentication: leafAuthentication)
			}
		}
		var learnedKeys: [Slim.HPKEPublicKeyRef: MLS.HpkePublicKey] = [:]
		var pathNodes:
			[(
				node: MLS.TreeKEM.PathNode<Slim.HPKEPublicKeyRef>,
				publicKey: MLS.HpkePublicKey?
			)] = []
		for node in commit.path?.nodes ?? [] {
			var key: MLS.HpkePublicKey?
			switch resolver.resolve(node.encryptionKeyRef, using: provider) {
			case .resolved(let found):
				key = found
				learnedKeys[node.encryptionKeyRef] = found
			case .unresolved: break
			case .invalid(let error): throw error
			}
			var ciphertexts: [MLS.HpkeCiphertext?] = []
			for ref in node.encryptedPathSecretRefs {
				switch resolver.resolve(ref, using: provider) {
				case .resolved(let ciphertext): ciphertexts.append(ciphertext)
				case .unresolved: ciphertexts.append(nil)
				case .invalid(let error): throw error
				}
			}
			pathNodes.append(
				(
					MLS.TreeKEM.PathNode(
						encryptionKey: node.encryptionKeyRef,
						encryptedPathSecrets: ciphertexts), key
				))
		}
		// -01 §9.2: the framing signature is absent iff §9.4 applies, decided
		// before any signature_ref is resolved.
		let senderKeyRef = try Slim.SignaturePublicKeyRef.compute(
			for: frame.signatureKey, using: provider)
		let singleSignature = commit.path?.leafNode.signatureKeyRef == senderKeyRef
		switch (singleSignature, frame.content.auth.signature == nil) {
		case (true, false): throw Slim.WireRuleError.commitSignatureUnexpected
		case (false, true): throw Slim.WireRuleError.commitSignatureMissing
		default: break
		}
		let signature = try framingSignature(
			frame, from: resolver, using: provider, missing: &missing)
		guard missing.isEmpty, let resolved, let pathLeaf = pathLeafOrNone
		else {
			throw Slim.UnresolvedReferences(missing: missing)
		}
		if singleSignature {
			guard let pathLeaf else {
				preconditionFailure("a single-signature commit has a path")
			}
			try verifyOuterUpdateHash(of: pathLeaf, in: frame, provider)
		} else if let publicMessage {
			guard let signature else {
				preconditionFailure(
					"a commit that needs a framing signature has one")
			}
			try verifyFraming(publicMessage, signature, frame, provider)
		}
		do {
			try Self.requireSlimMLS(resolved.map(\.proposal), pathLeaf: pathLeaf)
			var learnedSignatures = Dictionary(
				resolved.compactMap { $0.proposal.leaf?.signatureEntry }
			) { first, _ in first }
			for entry in resolved.compactMap({ $0.proposal.leaf?.keyEntry }) {
				learnedKeys[entry.0] = entry.1
			}
			if let pathLeaf {
				learnedSignatures[pathLeaf.signatureEntry.0] =
					pathLeaf.signatureEntry.1
				if let entry = pathLeaf.keyEntry { learnedKeys[entry.0] = entry.1 }
			}
			let input = MLS.GroupEngine.CommitInput<Slim.EngineProjection>(
				committer: frame.sender,
				proposals: resolved.map { ($0.proposal, $0.sender) },
				path: pathLeaf.map { ($0, pathNodes) },
				confirmedTranscriptHashInput: try frame.content
					.confirmedTranscriptHashInput(),
				confirmationTag: confirmationTag)
			return .pending(
				Slim.PendingCommit(
					try core.validatedCommit(
						input, memberships: [membership], psk: psk,
						currentTime: lifetimeCheck.unixSeconds,
						provider: provider,
						postCommitCheck: postCommitCheck),
					learnedKeys: learnedKeys,
					learnedSignatures: learnedSignatures,
					welcomeInputs: nil, confirmationTag: confirmationTag))
		} catch MLS.TreeKEM.TreeError.unresolvedPathSecretCiphertext(
			let pathIndex, let position)
		{
			throw Slim.UnresolvedReferences(
				missing: [
					Slim.ReferenceID(
						commit.path!.nodes[pathIndex]
							.encryptedPathSecretRefs[position])
				])
		} catch {
			return .rejected(
				MLS.CommitRejection(
					sender: frame.sender, epoch: frame.content.content.epoch,
					reason: error))
		}
	}

	/// The framing signature of `frame`, inline or resolved from its
	/// signature_ref; an unresolved reference is added to `missing`.
	func framingSignature(
		_ frame: Frame, from resolver: MLS.Slim.LargeObjectResolver,
		using provider: any MLS.CipherSuiteProvider,
		missing: inout Set<MLS.Slim.ReferenceID>
	) throws -> MLS.Slim.Signature? {
		switch frame.content.auth.signature {
		case .signature(let inline): return inline
		case .signatureRef(let ref):
			switch resolver.resolve(ref, using: provider) {
			case .resolved(let found): return found
			case .unresolved: missing.insert(MLS.Slim.ReferenceID(ref))
			case .invalid(let error): throw error
			}
		case nil: break
		}
		return nil
	}

	/// -01 §9.4 for a commit with no framing signature: `pathLeaf` verifies
	/// under the standard leaf rule at the sender's placement and carries the
	/// OuterUpdateHash of `frame`'s commit under the current GroupContext.
	func verifyOuterUpdateHash(
		of pathLeaf: MLS.Slim.ResolvedLeafNode, in frame: Frame,
		_ provider: any MLS.CipherSuiteProvider
	) throws {
		try pathLeaf.verifyLeafSignature(
			at: .inGroup(groupID: context.groupID, leafIndex: frame.sender),
			using: provider)
		let expected = try MLS.Slim.OuterUpdateHash.compute(
			for: frame.content.content, wireFormat: frame.content.wireFormat,
			groupContext: context, using: provider)
		guard try pathLeaf.leafNode.outerUpdateHash() == expected else {
			throw MLS.CryptoError.signatureVerificationFailed
		}
	}

	/// Verifies a public message's framing `signature` under the sender's key.
	func verifyFraming(
		_ message: MLS.Slim.PublicMessage, _ signature: MLS.Slim.Signature, _ frame: Frame,
		_ provider: any MLS.CipherSuiteProvider
	) throws {
		guard
			try MLS.verifyWithLabel(
				provider, publicKey: frame.signatureKey, label: "FramedContentTBS",
				content: try message.content.signedContent(
					wireFormat: MLS.Slim.Envelope.clear.wireFormat,
					groupContext: context
				).toBeSigned(), signature: signature.data)
		else { throw MLS.CryptoError.signatureVerificationFailed }
	}

	/// A private proposal's outcome, after its key is spent: unresolved
	/// references are held for a retry and any other failure is a rejection,
	/// so the spent generation is never lost.
	func privateProposalOutcome(
		_ provider: any MLS.CipherSuiteProvider, _ frame: Frame,
		carrier: MLS.Slim.LargeObjectCarrier
	) -> MLS.Slim.ProposalVerification {
		do {
			return try proposalOutcome(
				provider, frame, carrier: carrier, verifying: nil)
		} catch let error as MLS.Slim.UnresolvedReferences {
			return .unresolved(
				MLS.Slim.UnresolvedMessage(
					missing: error.missing, frame: frame))
		} catch {
			return .rejected(
				MLS.CommitRejection(
					sender: frame.sender, epoch: frame.content.content.epoch,
					reason: error))
		}
	}

	/// Resolves a proposal's references and, for a public one, verifies its
	/// referenced signature. Throws ``MLS/Slim/UnresolvedReferences`` for
	/// anything unresolved.
	func proposalOutcome(
		_ provider: any MLS.CipherSuiteProvider, _ frame: Frame,
		carrier: MLS.Slim.LargeObjectCarrier,
		verifying publicMessage: MLS.Slim.PublicMessage?
	) throws -> MLS.Slim.ProposalVerification {
		guard case .proposal(let proposal) = frame.content.content.content else {
			throw MLS.GroupError.notAProposal
		}
		let resolver = try resolver(carrier: carrier, using: provider)
		var missing: Set<MLS.Slim.ReferenceID> = []
		var resolved: MLS.Slim.ResolvedProposal?
		do {
			resolved = try MLS.Slim.ResolvedProposal(
				resolving: proposal, from: resolver, using: provider,
				classifier: classifier, authentication: leafAuthentication)
		} catch let error as MLS.Slim.UnresolvedReferences {
			missing.formUnion(error.missing)
		}
		let signature = try framingSignature(
			frame, from: resolver, using: provider, missing: &missing)
		guard missing.isEmpty, let resolved, let signature else {
			throw MLS.Slim.UnresolvedReferences(missing: missing)
		}
		if let publicMessage {
			try verifyFraming(publicMessage, signature, frame, provider)
		}
		return .verified(
			MLS.Slim.VerifiedProposal(
				sender: frame.sender, epoch: frame.content.content.epoch,
				groupID: context.groupID, proposal: proposal,
				ref: try frame.content.proposalRef(provider), resolved: resolved))
	}
}
