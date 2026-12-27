import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import MLSSecretTree
import MLSTreeMath
import MLSVectorSupport
import SecretBytes
import Testing

@testable import MLSProfileRFC9420

@Suite("message-protection.json (mlswg/mls-implementations, official)")
struct MessageProtectionTests {
	static let provider = SwiftCryptoProvider()

	static let records =
		(try! VectorFile.load("message-protection", as: [MessageProtectionVector].self))
		.filter { provider.supportedCipherSuites.map(\.id).contains($0.cipherSuite) }

	static let senderIndex = MLS.LeafIndex(value: 1)
	static let receiverIndex = MLS.LeafIndex(value: 0)

	private func groupContext(_ record: MessageProtectionVector, suite: MLS.CipherSuite)
		-> MLS.RFC9420.GroupContext
	{
		MLS.RFC9420.GroupContext(
			version: .mls10, cipherSuite: suite, groupID: record.groupID.bytes,
			epoch: record.epoch,
			treeHash: record.treeHash.bytes,
			confirmedTranscriptHash: record.confirmedTranscriptHash.bytes,
			extensions: [])
	}

	private func verificationKey(_ record: MessageProtectionVector) -> MLS.SignaturePublicKey {
		.init(record.signaturePub.bytes)
	}

	private func signingKey(_ record: MessageProtectionVector) throws -> MLS.SignatureSecretKey
	{
		try .init(record.signaturePriv.bytes)
	}

	private func decodeMessage(_ data: Data) throws -> MLS.RFC9420.Message {
		var reader = MLS.Reader(data)
		let message = try MLS.RFC9420.Message(from: &reader)
		try reader.finish()
		return message
	}

	private func group(_ record: MessageProtectionVector, member: MLS.LeafIndex)
		throws -> MLS.RFC9420.Group
	{
		let suite = MLS.CipherSuite(id: record.cipherSuite)
		let context = groupContext(record, suite: suite)
		let secrets = MLS.RFC9420.Group.MessageSecrets(
			groupContext: context,
			senderDataSecret: try SecretBytes(bytes: record.senderDataSecret.bytes),
			signatureKeys: [Self.senderIndex: verificationKey(record)],
			tree: try MLS.SecretTree.ConsumingSecretTree(
				encryptionSecret: record.encryptionSecret.bytes,
				leafCount: try MLS.LeafCount(validating: 2)))
		let core = try MLS.RFC9420.GroupCore(
			context: context,
			tree: try MLS.RFC9420.RatchetTree(nodes: [nil, nil, nil]),
			interimTranscriptHash: Data(),
			epoch: MLS.RFC9420.Group.EpochSecrets(
				restoringInitSecret: try SecretBytes(
					bytes: Data(repeating: 1, count: 32)),
				exporterSecret: try SecretBytes(
					bytes: Data(repeating: 2, count: 32)),
				epochAuthenticator: Data(repeating: 3, count: 32),
				membershipKey: try SecretBytes(bytes: record.membershipKey.bytes)),
			resumptionPsks: [:], messageSecrets: [record.epoch: secrets])
		return MLS.RFC9420.Group(
			core: core,
			memberships: [MLS.RFC9420.Membership(leafIndex: member, secretKeys: [:])])
	}

	@Test(
		"proposal/commit pub verify and unwrap to the raw content and re-protect; application refuses public framing",
		arguments: records
	)
	func publicMessagesMatchVector(_ record: MessageProtectionVector) throws {
		let suite = MLS.CipherSuite(id: record.cipherSuite)
		let provider = try #require(Self.provider.cipherSuiteProvider(for: suite))
		let context = groupContext(record, suite: suite)

		try checkHandshake(
			.proposal(try MLS.RFC9420.Proposal(mlsEncoded: record.proposal.bytes)),
			pub: record.proposalPub, provider: provider, context: context,
			record: record)
		try checkHandshake(
			.commit(try MLS.RFC9420.Commit(mlsEncoded: record.commit.bytes)),
			pub: record.commitPub, provider: provider, context: context, record: record)

		let framedContent = MLS.RFC9420.FramedContent(
			groupID: record.groupID.bytes, epoch: record.epoch,
			sender: .member(Self.senderIndex),
			authenticatedData: Data(), content: .application(record.application.bytes))
		// Protecting application content as a PublicMessage MUST fail.
		#expect(throws: MLS.FramingError.applicationContentMustNotBePublic) {
			_ = try MLS.RFC9420.protectPublic(
				provider, content: framedContent, groupContext: context,
				confirmationTag: nil,
				signingKey: try signingKey(record),
				membershipKey: record.membershipKey.bytes)
		}
	}

	private func checkHandshake(
		_ content: MLS.RFC9420.Content, pub: HexData,
		provider: any MLS.CipherSuiteProvider,
		context: MLS.RFC9420.GroupContext, record: MessageProtectionVector
	) throws {
		// pub verifies and unwraps to the raw content.
		guard case .publicMessage(let decodedPub) = try decodeMessage(pub.bytes) else {
			Issue.record("expected a PublicMessage")
			return
		}
		#expect(
			try MLS.RFC9420.verifyPublic(
				provider, message: decodedPub, groupContext: context,
				verificationKey: verificationKey(record),
				membershipKey: record.membershipKey.bytes))
		#expect(decodedPub.content.content == content)

		// Re-protecting the raw content produces a PublicMessage that
		// verifies with the same keys (not byte-identical: signatures are
		// randomized under CryptoKit on every suite here, though
		// swift-crypto's BoringSSL backend on Linux signs Ed25519
		// deterministically).
		let framedContent = MLS.RFC9420.FramedContent(
			groupID: record.groupID.bytes, epoch: record.epoch,
			sender: .member(Self.senderIndex),
			authenticatedData: Data(), content: content)
		let confirmationTag: MLS.ConfirmationTag? =
			if case .commit = content { decodedPub.auth.confirmationTag } else { nil }
		let reprotected = try MLS.RFC9420.protectPublic(
			provider, content: framedContent, groupContext: context,
			confirmationTag: confirmationTag,
			signingKey: try signingKey(record),
			membershipKey: record.membershipKey.bytes)
		#expect(
			try MLS.RFC9420.verifyPublic(
				provider, message: reprotected, groupContext: context,
				verificationKey: verificationKey(record),
				membershipKey: record.membershipKey.bytes))
	}

	@Test(
		"each official priv opens through a receiving Group to the vector's raw content",
		arguments: records
	)
	func officialPrivateMessagesOpenThroughGroup(_ record: MessageProtectionVector) throws {
		let suite = MLS.CipherSuite(id: record.cipherSuite)
		let provider = try #require(Self.provider.cipherSuiteProvider(for: suite))
		let proposal = MLS.RFC9420.Content.proposal(
			try MLS.RFC9420.Proposal(mlsEncoded: record.proposal.bytes))
		let commit = MLS.RFC9420.Content.commit(
			try MLS.RFC9420.Commit(mlsEncoded: record.commit.bytes))
		let application = MLS.RFC9420.Content.application(record.application.bytes)

		for (content, priv) in [
			(proposal, record.proposalPriv), (commit, record.commitPriv),
			(application, record.applicationPriv),
		] {
			guard case .privateMessage(let message) = try decodeMessage(priv.bytes)
			else {
				Issue.record("expected a PrivateMessage")
				return
			}
			var receiver = try group(record, member: Self.receiverIndex)
			let opened = try receiver.openPrivate(provider, message)
			#expect(opened.authenticated.content.content == content)
			#expect(opened.senderLeaf == Self.senderIndex)
		}
	}
}
