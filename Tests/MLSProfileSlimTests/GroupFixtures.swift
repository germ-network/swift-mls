import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import SecretBytes
import Testing

/// Members with real keys and one-package KeyPackage batches, and groups
/// created from them.
extension Fixture {
	static func slimCapabilities(_ suite: MLS.CipherSuite) -> MLS.Capabilities {
		capabilities(
			suite,
			extensions: [appDataDictionaryType, MLS.Slim.Draft01.ExtensionType.slimMLS])
	}

	struct Member {
		let signer: Signer
		let leafSecretKey: MLS.HpkeSecretKey
		let keyPackage: MLS.Slim.KeyPackage
		/// Everything `keyPackage` references.
		let carrier: MLS.Slim.LargeObjectCarrier
		let initSecretKey: MLS.HpkeSecretKey

		var provider: any MLS.CipherSuiteProvider { signer.provider }
		var sign: MLS.SigningClosure { signer.signingClosure }

		func create(
			groupID: Data = Data("group".utf8), extensions: [MLS.Extension] = [],
			epochSecret: SecretBytes? = nil,
			classifier: MLS.Slim.CustomProposalClassifier = .opaque,
			postCommitCheck: MLS.Slim.Group.StateCheck? = nil
		) throws -> MLS.Slim.Group {
			try MLS.Slim.Group.create(
				provider, groupID: groupID, keyPackage: keyPackage,
				carrier: carrier,
				leafSecretKey: leafSecretKey, extensions: extensions,
				epochSecret: epochSecret
					?? SecretBytes(randomByteCount: provider.hashSize),
				lifetimeCheck: .unchecked, leafAuthentication: .standard,
				classifier: classifier, postCommitCheck: postCommitCheck)
		}
	}

	static func member(
		_ suite: MLS.CipherSuite = .init(id: 0x0001), identity: String = "alice",
		capabilities: MLS.Capabilities? = nil,
		lifetime: MLS.Lifetime = MLS.Lifetime(notBefore: 0, notAfter: .max)
	) throws -> Member {
		let signer = try Signer(suite, identity: identity)
		let provider = signer.provider
		let (leafSecretKey, leafKey) = try provider.hpkeGenerateKeyPair()
		let (initSecretKey, initKey) = try provider.hpkeGenerateKeyPair()
		let batch = try MLS.Slim.KeyPackage.makeBatch(
			[
				MLS.Slim.KeyPackage.BatchEntry(
					initKey: initKey, encryptionKey: leafKey,
					lifetime: lifetime,
					capabilities: capabilities ?? slimCapabilities(suite))
			], signatureKey: signer.publicKey, credential: signer.credential,
			sign: signer.signingClosure, using: provider)
		return Member(
			signer: signer, leafSecretKey: leafSecretKey,
			keyPackage: batch.keyPackages[0], carrier: batch.carrier,
			initSecretKey: initSecretKey)
	}

	/// A commit sent by `group`'s member and applied to the sender.
	struct Sent {
		let message: MLS.Slim.Message
		let carrier: MLS.Slim.LargeObjectCarrier
		/// The sender's group before the commit applies, with any generation
		/// the seal spent.
		let before: MLS.Slim.Group
		/// The sender's group at the new epoch.
		let after: MLS.Slim.Group
		let effects: MLS.CommitEffects
		/// What a member added by this commit joins from.
		let welcome: Welcome
		/// The SlimWelcome the commit emitted; nil when it added nobody.
		var sentWelcome: MLS.Slim.SentWelcome? = nil
	}

	struct Welcome {
		let context: MLS.GroupContext
		let tree: [MLS.Slim.Node?]
		let inputs: MLS.Slim.PendingCommit.WelcomeInputs
		let confirmationTag: MLS.ConfirmationTag
	}

	static func commit(
		_ group: MLS.Slim.Group, _ member: Member,
		proposals: [MLS.Slim.ProposalOrRef] = [],
		verifiedProposals: [MLS.Slim.VerifiedProposal] = [],
		carrier: MLS.Slim.LargeObjectCarrier = .init(), path: Bool = true,
		framing: MLS.Slim.Envelope = .clear,
		presentation: MLS.Slim.WelcomePresentation = .encrypted,
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil },
		newIdentity: MLS.NewSigningIdentity? = nil, sign: MLS.SigningClosure? = nil
	) throws -> Sent {
		let transition = try group.committing(
			member.provider, proposals: proposals, verifiedProposals: verifiedProposals,
			carrier: carrier, sign: sign ?? member.sign,
			randomness: path ? try .generate(member.provider) : nil,
			lifetimeCheck: .unchecked, framing: framing, welcome: presentation,
			psk: psk,
			newIdentity: newIdentity)
		let before = transition.group
		let sent = transition.takeOutput()
		let message = sent.message
		let sentCarrier = sent.carrier
		let sentWelcome = sent.welcome
		let pending = sent.takePending()
		let inputs = pending.welcomeInputs
		let welcome = Welcome(
			context: pending.newContext, tree: try pending.newTreeNodes(),
			inputs: try #require(inputs),
			confirmationTag: pending.confirmationTag)
		let applied = try pending.apply(onto: before)
		return Sent(
			message: message, carrier: sentCarrier, before: before,
			after: applied.group, effects: applied.output, welcome: welcome,
			sentWelcome: sentWelcome)
	}

	/// `joiner` joined into the group `sent` produced, given `carrier`
	/// (default: everything `sent.after` holds about its tree).
	static func join(
		_ joiner: Member, _ sent: Sent, at leaf: UInt32,
		carrier: MLS.Slim.LargeObjectCarrier? = nil, signer: UInt32 = 0,
		context: MLS.GroupContext? = nil, tree: [MLS.Slim.Node?]? = nil,
		classifier: MLS.Slim.CustomProposalClassifier = .opaque,
		postCommitCheck: MLS.Slim.Group.StateCheck? = nil
	) throws -> MLS.Slim.Group {
		let index = MLS.LeafIndex(value: leaf)
		return try MLS.Slim.Group.makeJoined(
			joiner.provider, context: context ?? sent.welcome.context,
			tree: tree ?? sent.welcome.tree,
			carrier: carrier ?? sent.after.treeObjects(),
			signer: MLS.LeafIndex(value: signer), myLeafIndex: index,
			leafSecretKey: joiner.leafSecretKey,
			joinerSecret: sent.welcome.inputs.joinerSecret,
			pskSecret: sent.welcome.inputs.pskSecret,
			pathSecret: sent.welcome.inputs.pathSecrets[index],
			confirmationTag: sent.welcome.confirmationTag,
			leafAuthentication: .standard, classifier: classifier,
			postCommitCheck: postCommitCheck)
	}

	static func add(_ joiner: Member) -> MLS.Slim.ProposalOrRef {
		.proposal(.add(joiner.keyPackage))
	}

	/// What receiving a commit produced, with the group after receiving it.
	struct Received {
		let group: MLS.Slim.Group
		let result: Result

		enum Result {
			case applied(MLS.CommitEffects)
			case rejected(any Error)
			case unresolved(MLS.Slim.UnresolvedMessage)
		}

		/// The group after applying the commit; fails the test otherwise.
		var applied: MLS.Slim.Group {
			get throws {
				guard case .applied = result else {
					throw Failure("commit was not applied: \(result)")
				}
				return group
			}
		}

		var rejection: (any Error)? {
			if case .rejected(let error) = result { return error }
			return nil
		}

		var unresolved: MLS.Slim.UnresolvedMessage? {
			if case .unresolved(let held) = result { return held }
			return nil
		}
	}

	struct Failure: Error {
		let reason: String
		init(_ reason: String) { self.reason = reason }
	}

	/// `member` receiving `message` in `group`, applying it when valid. An
	/// invalid public commit throws.
	static func receive(
		_ group: MLS.Slim.Group, _ member: Member, _ message: MLS.Slim.Message,
		carrier: MLS.Slim.LargeObjectCarrier,
		verifiedProposals: [MLS.Slim.VerifiedProposal] = [],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil },
		lifetimeCheck: MLS.LifetimeCheck = .unchecked
	) throws -> Received {
		try receive(
			group, member.provider, message, carrier: carrier,
			verifiedProposals: verifiedProposals, psk: psk, lifetimeCheck: lifetimeCheck
		)
	}

	static func receive(
		_ group: MLS.Slim.Group, _ provider: any MLS.CipherSuiteProvider,
		_ message: MLS.Slim.Message, carrier: MLS.Slim.LargeObjectCarrier,
		verifiedProposals: [MLS.Slim.VerifiedProposal] = [],
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil },
		lifetimeCheck: MLS.LifetimeCheck = .unchecked
	) throws -> Received {
		if case .publicMessage(let message) = message {
			let applied = try group.validating(
				provider, commit: message, carrier: carrier,
				verifiedProposals: verifiedProposals, psk: psk,
				lifetimeCheck: lifetimeCheck
			).apply(onto: group)
			return Received(group: applied.group, result: .applied(applied.output))
		}
		var live = group
		let validation = try live.validate(
			provider, decryptingCommit: try message.asPrivate, carrier: carrier,
			verifiedProposals: verifiedProposals, psk: psk, lifetimeCheck: lifetimeCheck
		)
		return try outcome(validation, live)
	}

	static func outcome(
		_ validation: consuming MLS.Slim.CommitValidation, _ live: MLS.Slim.Group
	) throws -> Received {
		switch consume validation {
		case .pending(let pending):
			let applied = try pending.apply(onto: live)
			return Received(group: applied.group, result: .applied(applied.output))
		case .rejected(let rejection):
			return Received(group: live, result: .rejected(rejection.reason))
		case .unresolved(let held):
			return Received(group: live, result: .unresolved(held))
		}
	}

	static func receive(
		_ group: MLS.Slim.Group, _ member: Member, _ sent: Sent,
		carrier: MLS.Slim.LargeObjectCarrier? = nil
	) throws -> Received {
		try receive(group, member, sent.message, carrier: carrier ?? sent.carrier)
	}

	/// Alice's two-member group with bob joined: both at epoch 1.
	static func pair(
		_ suite: MLS.CipherSuite = .init(id: 0x0001), framing: MLS.Slim.Envelope = .clear,
		groupID: Data = Data("group".utf8),
		postCommitCheck: MLS.Slim.Group.StateCheck? = nil
	) throws -> (
		alice: Member, bob: Member, a: MLS.Slim.Group, b: MLS.Slim.Group
	) {
		let alice = try member(suite)
		let bob = try member(suite, identity: "bob")
		let sent = try commit(
			try alice.create(groupID: groupID), alice, proposals: [add(bob)],
			carrier: bob.carrier, path: false, framing: framing)
		return (
			alice, bob, sent.after,
			try join(bob, sent, at: 1, postCommitCheck: postCommitCheck)
		)
	}
}

extension MLS.Slim.Message {
	var asPublic: MLS.Slim.PublicMessage {
		get throws {
			guard case .publicMessage(let message) = self else {
				throw Fixture.Failure("not a PublicMessage")
			}
			return message
		}
	}

	var asPrivate: MLS.PrivateMessage {
		get throws {
			guard case .privateMessage(let message) = self else {
				throw Fixture.Failure("not a PrivateMessage")
			}
			return message
		}
	}
}
