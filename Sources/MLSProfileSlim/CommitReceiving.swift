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
	/// Validates a public commit.
	///
	/// First authenticity: group, epoch, membership tag
	/// Then SlimMLS §9.5: resolve the references, verify the referenced signature
	/// Validate the proposals, decrypt the member's path secret,
	/// check the derived keys against the path's references,
	/// and verify the confirmation tag.
	///
	/// Throws if the commit isn't valid. An unresolvable reference throws
	/// ``MLS/Slim/UnresolvedReferences``; resubmit the commit with more objects.
	public func validating(
		_ provider: any MLS.CipherSuiteProvider,
		commit message: MLS.Slim.PublicMessage,
		carrier: MLS.Slim.LargeObjectCarrier = .init(),
		verifiedProposals: [MLS.Slim.VerifiedProposal] = [],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil },
		lifetimeCheck: MLS.LifetimeCheck
	) throws -> MLS.Slim.PendingCommit {
		let frame = try publicFrame(provider, message, expecting: .commit)
		return try commitOutcome(
			provider, frame, carrier: carrier,
			verifiedProposals: verifiedProposals, psk: psk,
			lifetimeCheck: lifetimeCheck, verifying: message
		).get()
	}

	/// Decrypts and validates a private commit.
	///
	/// Unlike the public variant, consumes a generation key, so is a mutating method.
	///
	/// First authenticity: group, epoch, AEAD and inline signature
	/// Then resolves the references and validates the commit as
	/// ``validating(_:commit:carrier:verifiedProposals:psk:lifetimeCheck:)``
	/// does.
	///
	/// The decryption mutates the group in place to consume the private message generation
	/// If this throws, nothing was spent.
	///
	/// - A commit with an unresolvable reference returns `.unresolved`: its key
	///   is spent, so retry with
	///   ``validating(_:held:carrier:verifiedProposals:psk:)``.
	/// - A commit that opens but isn't valid returns `.rejected`: its key is spent.
	///
	/// For now, save the group once you're finished with the message: either after
	/// applying the commit, or after deciding not to.
	///
	/// `psk` runs while this group is being modified, so it must not access the
	/// group. Look up anything it needs from the group before the call.
	public mutating func validate(
		_ provider: any MLS.CipherSuiteProvider,
		decryptingCommit message: MLS.PrivateMessage,
		carrier: MLS.Slim.LargeObjectCarrier = .init(),
		verifiedProposals: [MLS.Slim.VerifiedProposal] = [],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil },
		lifetimeCheck: MLS.LifetimeCheck
	) throws -> MLS.Slim.CommitValidation {
		let frame = try privateFrame(provider, message, expecting: .commit)
		return privateCommitOutcome(
			provider, frame, carrier: carrier,
			verifiedProposals: verifiedProposals, psk: psk,
			lifetimeCheck: lifetimeCheck)
	}

	/// Retries a private commit that returned `.unresolved`, with a carrier
	/// holding the missing objects. Its framing was verified when it opened,
	/// so nothing is spent here and the group state is unchanged. Throws
	/// `wrongGroup` or `wrongEpoch` when `message` was opened in another group
	/// or epoch than `self`'s, and `notACommit` for a held proposal, before
	/// resolving anything.
	public func validating(
		_ provider: any MLS.CipherSuiteProvider,
		held message: MLS.Slim.UnresolvedMessage,
		carrier: MLS.Slim.LargeObjectCarrier,
		verifiedProposals: [MLS.Slim.VerifiedProposal] = [],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil }
	) throws -> MLS.Slim.CommitValidation {
		try requireCurrent(message)
		guard case .commit = message.frame.content.content.content else {
			throw MLS.GroupError.notACommit
		}
		return privateCommitOutcome(
			provider, message.frame, carrier: carrier,
			verifiedProposals: verifiedProposals, psk: psk,
			lifetimeCheck: message.lifetimeCheck)
	}

	/// Verifies a public proposal and resolves its slim references. Spends no
	/// key, so the group is unchanged.
	///
	/// Throws if the proposal isn't valid. An unresolvable reference
	/// throws ``MLS/Slim/UnresolvedReferences``, you can try again with
	/// more objects.
	public func verifying(
		_ provider: any MLS.CipherSuiteProvider,
		proposal message: MLS.Slim.PublicMessage,
		carrier: MLS.Slim.LargeObjectCarrier = .init()
	) throws -> MLS.Slim.VerifiedProposal {
		let frame = try publicFrame(provider, message, expecting: .proposal)
		return try proposalOutcome(
			provider, frame, carrier: carrier, verifying: message)
	}

	/// Decrypts and verifies a private proposal, and resolves its slim references
	///
	/// This decryption consumes the sender's handshake generation, mutating
	/// the group in place.
	///
	/// If this throws, no generation was spent.
	public mutating func verify(
		_ provider: any MLS.CipherSuiteProvider,
		decryptingProposal message: MLS.PrivateMessage,
		carrier: MLS.Slim.LargeObjectCarrier = .init()
	) throws -> MLS.Slim.ProposalVerification {
		let frame = try privateFrame(provider, message, expecting: .proposal)
		return privateProposalOutcome(provider, frame, carrier: carrier)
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
	/// ``verify(_:decryptingProposal:carrier:)`` and
	/// ``validate(_:decryptingCommit:carrier:verifiedProposals:psk:lifetimeCheck:)``.
	public func unprotecting(
		_ provider: any MLS.CipherSuiteProvider,
		_ message: MLS.PrivateMessage
	) throws -> MLS.Slim.Transition<MLS.Slim.Unprotected> {
		guard message.contentType == .application else {
			throw MLS.GroupError.wrongContentType(message.contentType)
		}
		var group = self
		let frame = try group.openedFrame(provider, message)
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
	/// A message whose framing is authentic.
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
		guard held.base == context else { throw MLS.GroupError.staleBase }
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
	/// signature.
	mutating func privateFrame(
		_ provider: any MLS.CipherSuiteProvider, _ message: MLS.PrivateMessage,
		expecting kind: MLS.ContentType
	) throws -> Frame {
		guard message.epoch == context.epoch else {
			throw MLS.GroupError.wrongEpoch(
				expected: context.epoch, actual: message.epoch)
		}
		guard message.contentType == kind else { throw Self.notThe(kind) }
		return try openedFrame(provider, message)
	}

	/// The AEAD and the inline framing signature of `message`, which may be
	/// from a retained earlier epoch.
	mutating func openedFrame(
		_ provider: any MLS.CipherSuiteProvider, _ message: MLS.PrivateMessage
	) throws -> Frame {
		try core.openPrivate(
			message, localLeaves: [membership.leafIndex], provider,
			decode: { reader in
				try MLS.Slim.PrivateMessageContent.decode(
					Data(try reader.readBytes(reader.bytesRemaining)),
					contentType: message.contentType)
			},
			verify: { opened in
				let framed = MLS.Slim.FramedContent(
					groupID: message.groupID, epoch: message.epoch,
					sender: .member(opened.senderData.leafIndex),
					authenticatedData: message.authenticatedData,
					content: opened.body.content)
				let wireFormat = MLS.Slim.Envelope.encrypted.wireFormat
				guard case .signature(let signature) = opened.body.auth.signature,
					try MLS.verifyWithLabel(
						provider, publicKey: opened.senderSignatureKey,
						label: "FramedContentTBS",
						content: try framed.signedContent(
							wireFormat: wireFormat,
							groupContext: opened.groupContext
						).toBeSigned(), signature: signature.data)
				else { throw MLS.CryptoError.signatureVerificationFailed }
				return Frame(
					content: MLS.Slim.AuthenticatedContent(
						wireFormat: wireFormat, content: framed,
						auth: opened.body.auth),
					sender: opened.senderData.leafIndex,
					signatureKey: opened.senderSignatureKey)
			})
	}

	/// The outcome of a private commit whose key is spent: nothing throws.
	/// Missing objects, missing proposals and a failed PSK are held for a
	/// retry; anything else is a rejection.
	func privateCommitOutcome(
		_ provider: any MLS.CipherSuiteProvider, _ frame: Frame,
		carrier: MLS.Slim.LargeObjectCarrier,
		verifiedProposals: [MLS.Slim.VerifiedProposal],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes?,
		lifetimeCheck: MLS.LifetimeCheck
	) -> MLS.Slim.CommitValidation {
		var resolution = MLS.PreSharedKeyResolution()
		func held(
			objects: Set<MLS.Slim.ReferenceID>, proposals: Set<MLS.HashReference>
		) -> MLS.Slim.CommitValidation {
			.unresolved(
				MLS.Slim.UnresolvedMessage(
					missing: objects, missingProposals: proposals,
					preSharedKeyFailures: resolution.failures, frame: frame,
					base: context, lifetimeCheck: lifetimeCheck))
		}
		func rejected(_ reason: any Error) -> MLS.Slim.CommitValidation {
			.rejected(
				MLS.CommitRejection(
					sender: frame.sender, epoch: frame.content.content.epoch,
					reason: reason))
		}
		do {
			let outcome = try commitOutcome(
				provider, frame, carrier: carrier,
				verifiedProposals: verifiedProposals,
				psk: { try resolution.resolve($0, with: psk) },
				lifetimeCheck: lifetimeCheck, verifying: nil)
			switch consume outcome {
			case .success(let pending): return .pending(pending)
			case .failure(let error):
				return resolution.failures.isEmpty
					? rejected(error) : held(objects: [], proposals: [])
			}
		} catch let error as MLS.Slim.UnresolvedProposalList {
			return held(objects: error.objects, proposals: error.proposals)
		} catch let error as MLS.Slim.UnresolvedReferences {
			return held(objects: error.missing, proposals: [])
		} catch {
			return rejected(error)
		}
	}

	/// -01 §9.5 on an authentic commit: resolve (path HPKE keys and
	/// ciphertexts optional), verify a public commit's referenced signature,
	/// then validate and derive the next epoch. Throws
	/// ``MLS/Slim/UnresolvedReferences`` for anything unresolved
	/// (``MLS/Slim/UnresolvedProposalList`` when a private commit also names
	/// unknown proposals), and the resolution and signature errors. An engine
	/// failure is returned, since `psk` can itself throw `UnresolvedReferences`.
	/// `publicMessage` is the public message whose signature_ref to verify.
	func commitOutcome(
		_ provider: any MLS.CipherSuiteProvider, _ frame: Frame,
		carrier: MLS.Slim.LargeObjectCarrier,
		verifiedProposals: [MLS.Slim.VerifiedProposal],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes?,
		lifetimeCheck: MLS.LifetimeCheck, verifying publicMessage: MLS.Slim.PublicMessage?
	) throws -> Result<MLS.Slim.PendingCommit, any Error> {
		typealias Slim = MLS.Slim
		guard case .commit(let commit) = frame.content.content.content else {
			throw MLS.GroupError.notACommit
		}
		guard let confirmationTag = frame.content.auth.confirmationTag else {
			throw MLS.FramingError.confirmationTagMissing
		}
		let resolver = try resolver(carrier: carrier, using: provider)
		var missing: Set<Slim.ReferenceID> = []
		var missingProposals: Set<MLS.HashReference> = []
		func resolving<Value>(_ body: () throws -> Value) throws -> Value? {
			do { return try body() } catch let error as Slim.UnresolvedReferences {
				missing.formUnion(error.missing)
				return nil
			} catch let error as Slim.UnresolvedProposalList {
				missing.formUnion(error.objects)
				missingProposals.formUnion(error.proposals)
				return nil
			}
		}

		let resolved = try resolving {
			try resolvedProposals(
				commit.proposals, sender: frame.sender,
				verifiedProposals: verifiedProposals, from: resolver,
				using: provider, collectingUnknownProposals: publicMessage == nil)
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
		let signature = try framingSignature(
			frame, from: resolver, using: provider, missing: &missing)
		guard missing.isEmpty, let resolved, let pathLeaf = pathLeafOrNone, let signature
		else {
			if !missingProposals.isEmpty {
				throw Slim.UnresolvedProposalList(
					objects: missing, proposals: missingProposals)
			}
			throw Slim.UnresolvedReferences(missing: missing)
		}
		if let publicMessage {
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
			return .success(
				Slim.PendingCommit(
					try core.validatedCommit(
						input, memberships: [membership],
						psk: psk,
						currentTime: lifetimeCheck.unixSeconds,
						provider: provider,
						postCommitCheck: postCommitCheck),
					learnedKeys: learnedKeys,
					learnedSignatures: learnedSignatures,
					welcomeInputs: nil, confirmationTag: confirmationTag,
					opened: publicMessage == nil
						? Slim.PendingCommit.OpenedCommit(
							content: frame.content,
							lifetimeCheck: lifetimeCheck)
						: nil))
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
			return .failure(error)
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
		}
		return nil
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
			return .verified(
				try proposalOutcome(
					provider, frame, carrier: carrier, verifying: nil))
		} catch let error as MLS.Slim.UnresolvedReferences {
			return .unresolved(
				MLS.Slim.UnresolvedMessage(
					missing: error.missing, missingProposals: [],
					preSharedKeyFailures: [], frame: frame, base: context,
					lifetimeCheck: .unchecked))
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
	) throws -> MLS.Slim.VerifiedProposal {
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
		return MLS.Slim.VerifiedProposal(
			sender: frame.sender, epoch: frame.content.content.epoch,
			groupID: context.groupID, proposal: proposal,
			ref: try frame.content.proposalRef(provider), resolved: resolved,
			content: frame.content)
	}
}
