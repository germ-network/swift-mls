import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSProfileSlim
import MLSTreeMath
import MLSVocabulary
import Testing

@Suite("Slim framing (draft-robert-mls-slim-01 §9-§9.2)")
struct FramingTests {
	typealias Slim = MLS.Slim

	private static func varintPrefix(_ count: Int) -> [UInt8] {
		count < 0x40 ? [UInt8(count)] : [0x40 | UInt8(count >> 8), UInt8(count & 0xFF)]
	}

	private static func encodeAuth(
		_ auth: Slim.FramedContentAuthData, contentType: MLS.ContentType,
		in envelope: Slim.Envelope
	) throws -> Data {
		var writer = MLS.Writer()
		try auth.encode(contentType: contentType, in: envelope, to: &writer)
		return writer.data
	}

	private static func decodeAuth(
		_ bytes: Data, contentType: MLS.ContentType, in envelope: Slim.Envelope
	) throws -> Slim.FramedContentAuthData {
		var reader = MLS.Reader(bytes)
		let decoded = try Slim.FramedContentAuthData.decode(
			contentType: contentType, in: envelope, from: &reader)
		try reader.finish()
		return decoded
	}

	@Test("auth data is a presence octet, the SignatureOrRef, then the tag for commits")
	func authDataKnownAnswer() throws {
		let refAuth = Slim.FramedContentAuthData(
			signature: .signatureRef(
				Slim.SignatureRef(Data([0xAA, 0xBB, 0xCC, 0xDD]))),
			confirmationTag: nil)
		let expectedRefBytes = Data([0x01, 0x02, 0x04, 0xAA, 0xBB, 0xCC, 0xDD])
		#expect(
			try Self.encodeAuth(refAuth, contentType: .application, in: .clear)
				== expectedRefBytes)
		#expect(
			try Self.decodeAuth(expectedRefBytes, contentType: .application, in: .clear)
				== refAuth)

		let commitAuth = Slim.FramedContentAuthData(
			signature: .signature(Slim.Signature(Data([0x11, 0x22, 0x33]))),
			confirmationTag: MLS.ConfirmationTag(Data([0xEE, 0xFF])))
		let expectedCommitBytes = Data([
			0x01, 0x01, 0x03, 0x11, 0x22, 0x33, 0x02, 0xEE, 0xFF,
		])
		#expect(
			try Self.encodeAuth(commitAuth, contentType: .commit, in: .encrypted)
				== expectedCommitBytes)
		#expect(
			try Self.decodeAuth(
				expectedCommitBytes, contentType: .commit, in: .encrypted)
				== commitAuth)

		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signatureRef)) {
			_ = try Self.encodeAuth(commitAuth, contentType: .commit, in: .clear)
		}
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signatureRef)) {
			_ = try Self.decodeAuth(
				expectedCommitBytes, contentType: .commit, in: .clear)
		}
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signature)) {
			_ = try Self.encodeAuth(refAuth, contentType: .application, in: .encrypted)
		}
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signature)) {
			_ = try Self.decodeAuth(
				expectedRefBytes, contentType: .application, in: .encrypted)
		}
	}

	@Test(
		"auth data carries a confirmation tag exactly for commits; a commit without one does not encode"
	)
	func authDataConfirmationTagOnlyForCommit() throws {
		let sig = Slim.SignatureOrRef.signatureRef(Slim.SignatureRef(Data([0xAA, 0xBB])))
		let commitWithoutTag = Slim.FramedContentAuthData(
			signature: sig, confirmationTag: nil)
		#expect(throws: MLS.FramingError.confirmationTagMissing) {
			_ = try Self.encodeAuth(commitWithoutTag, contentType: .commit, in: .clear)
		}

		let tag = MLS.ConfirmationTag(Data([0xCC, 0xDD]))
		for contentType: MLS.ContentType in [.application, .proposal] {
			let withExtraTag = Slim.FramedContentAuthData(
				signature: sig, confirmationTag: tag)
			let withoutTag = Slim.FramedContentAuthData(
				signature: sig, confirmationTag: nil)
			let encoded = try Self.encodeAuth(
				withExtraTag, contentType: contentType, in: .clear)
			#expect(
				encoded
					== (try Self.encodeAuth(
						withoutTag, contentType: contentType, in: .clear)))
			#expect(
				try Self.decodeAuth(
					encoded, contentType: contentType, in: .clear)
					== withoutTag)
		}
	}

	@Test("in a public message an inline signature is rejected on decode and encode")
	func publicEnvelopeRejectsInlineSignature() throws {
		let content = Slim.FramedContent(
			groupID: Data([0xAA]),
			epoch: 1,
			sender: .external(0),
			authenticatedData: Data(),
			content: .application(Data([0xBB])))
		let inlineAuth = Slim.FramedContentAuthData(
			signature: .signature(Slim.Signature(Data([0x11, 0x22]))),
			confirmationTag: nil)
		let msg = Slim.PublicMessage(
			content: content, auth: inlineAuth, membershipTag: nil)
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signatureRef)) {
			_ = try msg.mlsEncoded()
		}

		var writer = MLS.Writer()
		try writer.encode(content)
		try inlineAuth.encode(contentType: .application, in: .encrypted, to: &writer)
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signatureRef)) {
			_ = try Slim.PublicMessage(mlsEncoded: writer.data)
		}
	}

	@Test("in private content a signature_ref is rejected on decode and encode")
	func privateEnvelopeRejectsSignatureRef() throws {
		let refAuth = Slim.FramedContentAuthData(
			signature: .signatureRef(Slim.SignatureRef(Data([0x11, 0x22]))),
			confirmationTag: nil)
		let pmc = Slim.PrivateMessageContent(
			content: .application(Data([0xBB])), auth: refAuth)
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signature)) {
			_ = try pmc.encode(paddingLength: 0)
		}

		var writer = MLS.Writer()
		try writer.writeOpaque(Data([0xBB]))
		try refAuth.encode(contentType: .application, in: .clear, to: &writer)
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signature)) {
			_ = try Slim.PrivateMessageContent.decode(
				writer.data, contentType: .application)
		}
	}

	@Test("application and proposal content without a signature is rejected")
	func missingSignatureRejectedForApplicationAndProposal() throws {
		for contentType: MLS.ContentType in [.application, .proposal] {
			for envelope: Slim.Envelope in [.clear, .encrypted] {
				#expect(throws: Slim.WireRuleError.signatureMissing(contentType)) {
					_ = try Self.decodeAuth(
						Data([0x00]), contentType: contentType,
						in: envelope)
				}
			}
		}
	}

	@Test("a commit without a framing signature is rejected as a single-signature commit")
	func commitWithoutSignatureIsSingleSignatureCommit() throws {
		let bytes = Data([0x00, 0x02, 0xEE, 0xFF])
		for envelope: Slim.Envelope in [.clear, .encrypted] {
			#expect(throws: Slim.WireRuleError.singleSignatureCommit) {
				_ = try Self.decodeAuth(
					bytes, contentType: .commit, in: envelope)
			}
		}
	}

	@Test(
		"remove, PSK, reinit, external init, group context extensions and app data update round-trip"
	)
	func leaflessProposalsRoundTrip() throws {
		let proposals: [(Slim.Proposal, MLS.KnownProposalType)] = [
			(.remove(MLS.LeafIndex(value: 3)), .remove),
			(
				.preSharedKey(
					.external(
						pskID: Data([0x01, 0x02]),
						nonce: Data([0x03, 0x04]))),
				.preSharedKey
			),
			(
				.reInit(
					MLS.ReInitProposal(
						groupID: Data([0xAA]), version: .mls10,
						cipherSuite: .init(id: 0x0001),
						extensions: [Slim.slimMLSExtension])),
				.reInit
			),
			(
				.externalInit(
					MLS.ExternalInitProposal(
						kemOutput: Data([0x11, 0x22, 0x33]))),
				.externalInit
			),
			(.groupContextExtensions([Slim.slimMLSExtension]), .groupContextExtensions),
			(
				// component_id uses the default uint16 wire width.
				.appDataUpdate(
					MLS.Extensions.AppDataUpdate(
						componentID: .init(0x8001),
						operation: .update(Data([0xDE, 0xAD])))),
				.appDataUpdate
			),
		]
		for (proposal, expectedType) in proposals {
			#expect(proposal.proposalType == MLS.ProposalType(expectedType))
			let bytes = try proposal.mlsEncoded()
			let decoded = try Slim.Proposal(mlsEncoded: bytes)
			#expect(decoded == proposal)
			#expect(try decoded.mlsEncoded() == bytes)
		}

		let dup = Slim.Proposal.groupContextExtensions([
			Slim.slimMLSExtension, Slim.slimMLSExtension,
		])
		#expect(
			throws: MLS.WireError.duplicateExtensionType(
				Slim.Draft01.ExtensionType.slimMLS)
		) {
			_ = try dup.mlsEncoded()
		}
		let dupBytes = Data([0x00, 0x07, 0x06, 0x00, 0x0C, 0x00, 0x00, 0x0C, 0x00])
		#expect(
			throws: MLS.WireError.duplicateExtensionType(
				Slim.Draft01.ExtensionType.slimMLS)
		) {
			_ = try Slim.Proposal(mlsEncoded: dupBytes)
		}
	}

	@Test("each leafless proposal is its uint16 type then its RFC 9420 body")
	func leaflessProposalsKnownAnswer() throws {
		let cases: [(Slim.Proposal, [UInt8])] = [
			(.remove(MLS.LeafIndex(value: 3)), [0x00, 0x03, 0x00, 0x00, 0x00, 0x03]),
			(
				.preSharedKey(.external(pskID: Data([0xAA]), nonce: Data([0xBB]))),
				[0x00, 0x04, 0x01, 0x01, 0xAA, 0x01, 0xBB]
			),
			(
				.reInit(
					MLS.ReInitProposal(
						groupID: Data([0xAA]), version: .mls10,
						cipherSuite: .init(id: 0x0001),
						extensions: [Slim.slimMLSExtension])),
				[
					0x00, 0x05, 0x01, 0xAA, 0x00, 0x01, 0x00, 0x01,
					0x03, 0x00, 0x0C, 0x00,
				]
			),
			(
				.externalInit(
					MLS.ExternalInitProposal(kemOutput: Data([0x11, 0x22]))),
				[0x00, 0x06, 0x02, 0x11, 0x22]
			),
			(
				.groupContextExtensions([Slim.slimMLSExtension]),
				[0x00, 0x07, 0x03, 0x00, 0x0C, 0x00]
			),
			(
				// component_id uses the default uint16 wire width.
				.appDataUpdate(
					MLS.Extensions.AppDataUpdate(
						componentID: .init(0x8001),
						operation: .update(Data([0xDE, 0xAD])))),
				[0x00, 0x08, 0x80, 0x01, 0x01, 0x02, 0xDE, 0xAD]
			),
		]
		for (proposal, expectedBytes) in cases {
			let expected = Data(expectedBytes)
			#expect(try proposal.mlsEncoded() == expected)
			#expect(try Slim.Proposal(mlsEncoded: expected) == proposal)
		}
	}

	private static func makeLeaf(
		source: MLS.LeafNodeSource, placement: Slim.LeafNode.Placement, nh: Int,
		suite: MLS.CipherSuite, proof: Slim.KeyPackageMerkleProof?
	) throws -> Slim.LeafNode {
		let caps = MLS.Capabilities(
			versions: [.mls10], cipherSuites: [suite],
			extensions: [], proposals: [], credentials: [.init(.basic)])
		let tbs = try Slim.LeafNodeTBS(
			encryptionKeyRef: Slim.HPKEPublicKeyRef(Data(repeating: 0x11, count: nh)),
			signatureKeyRef: Slim.SignaturePublicKeyRef(
				Data(repeating: 0x22, count: nh)),
			credentialRef: Slim.CredentialRef(Data(repeating: 0x33, count: nh)),
			capabilities: caps,
			source: source,
			extensions: [],
			placement: placement)
		return try Slim.LeafNode(
			tbs: tbs,
			signatureRef: Slim.SignatureRef(Data(repeating: 0x44, count: nh)),
			proof: proof)
	}

	private static func makeKeyPackage(suite: MLS.CipherSuite, nh: Int) throws
		-> Slim.KeyPackage
	{
		let leaf = try makeLeaf(
			source: .keyPackage(MLS.Lifetime(notBefore: 10, notAfter: 20)),
			placement: .keyPackage, nh: nh, suite: suite,
			proof: Slim.KeyPackageMerkleProof(leafIndex: 0, treeSize: 1, path: []))
		let outer = Slim.OuterKeyPackage(
			version: .mls10,
			cipherSuite: suite,
			initKeyRef: Slim.HPKEPublicKeyRef(Data(repeating: 0xAA, count: nh)),
			extensions: [])
		return Slim.KeyPackage(outerKeyPackage: outer, leafNode: leaf)
	}

	@Test(
		"add and update proposals round-trip with slim key packages and leaves",
		arguments: Fixture.suites)
	func addAndUpdateProposalsRoundTrip(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		let nh = try provider.hash(Data()).count
		let kp = try Self.makeKeyPackage(suite: suite, nh: nh)
		let updateLeaf = try Self.makeLeaf(
			source: .update,
			placement: .inGroup(
				groupID: Data([0xAA]), leafIndex: MLS.LeafIndex(value: 1)),
			nh: nh, suite: suite, proof: nil)
		let cases: [(Slim.Proposal, MLS.KnownProposalType)] = [
			(.add(kp), .add),
			(.update(updateLeaf), .update),
		]
		for (proposal, expectedType) in cases {
			#expect(proposal.proposalType == MLS.ProposalType(expectedType))
			let bytes = try proposal.mlsEncoded()
			let decoded = try Slim.Proposal(mlsEncoded: bytes)
			#expect(decoded == proposal)
			#expect(try decoded.mlsEncoded() == bytes)
		}
	}

	@Test("an unknown or custom proposal type is rejected")
	func unknownProposalTypeRejected() throws {
		for raw: UInt16 in [0x0000, 0x0009, 0xF001, 0xFD07, 0xFD09] {
			let bytes = Data([UInt8(raw >> 8), UInt8(raw & 0xFF), 0x00])
			#expect(throws: MLS.WireError.unknownProposalType(raw)) {
				_ = try Slim.Proposal(mlsEncoded: bytes)
			}
		}
	}

	@Test(
		"a ProposalOrRef round-trips as a proposal and as a reference; an unknown tag is rejected"
	)
	func proposalOrRefRoundTrips() throws {
		let items: [Slim.ProposalOrRef] = [
			.proposal(.remove(MLS.LeafIndex(value: 2))),
			.reference(MLS.HashReference(Data(repeating: 0xAB, count: 32))),
		]
		for item in items {
			let bytes = try item.mlsEncoded()
			let decoded = try Slim.ProposalOrRef(mlsEncoded: bytes)
			#expect(decoded == item)
			#expect(try decoded.mlsEncoded() == bytes)
		}
		for badTag: UInt8 in [0, 3] {
			#expect(throws: MLS.WireError.unknownProposalOrRefType(badTag)) {
				_ = try Slim.ProposalOrRef(mlsEncoded: Data([badTag, 0x00]))
			}
		}
	}

	@Test("ProposalOrRef tags a proposal 1 and a reference 2")
	func proposalOrRefKnownAnswer() throws {
		let prop = Slim.ProposalOrRef.proposal(.remove(MLS.LeafIndex(value: 2)))
		let expectedProp = Data([0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x02])
		#expect(try prop.mlsEncoded() == expectedProp)
		#expect(try Slim.ProposalOrRef(mlsEncoded: expectedProp) == prop)

		let ref = Slim.ProposalOrRef.reference(MLS.HashReference(Data([0xAA, 0xBB])))
		let expectedRef = Data([0x02, 0x02, 0xAA, 0xBB])
		#expect(try ref.mlsEncoded() == expectedRef)
		#expect(try Slim.ProposalOrRef(mlsEncoded: expectedRef) == ref)
	}

	@Test("a SlimCommit without a path round-trips with its presence octet")
	func commitWithoutPathRoundTrips() throws {
		let commits = [
			Slim.Commit(proposals: [], path: nil),
			Slim.Commit(
				proposals: [
					.proposal(.remove(MLS.LeafIndex(value: 1))),
					.reference(
						MLS.HashReference(Data(repeating: 0xAA, count: 32))),
				],
				path: nil),
		]
		for commit in commits {
			let bytes = try commit.mlsEncoded()
			let decoded = try Slim.Commit(mlsEncoded: bytes)
			#expect(decoded == commit)
			#expect(try decoded.mlsEncoded() == bytes)
		}
		#expect(throws: MLS.CodecError.invalidOptionalPresence(2)) {
			_ = try Slim.Commit(mlsEncoded: Data([0x00, 0x02]))
		}
	}

	@Test("a pathless SlimCommit is the proposals vector then presence octet 0")
	func commitWithoutPathKnownAnswer() throws {
		let commit = Slim.Commit(
			proposals: [.reference(MLS.HashReference(Data([0xAA, 0xBB])))],
			path: nil)
		let expected = Data([0x04, 0x02, 0x02, 0xAA, 0xBB, 0x00])
		#expect(try commit.mlsEncoded() == expected)
		#expect(try Slim.Commit(mlsEncoded: expected) == commit)
	}

	@Test("a SlimCommit with an update path round-trips", arguments: Fixture.suites)
	func commitWithPathRoundTrips(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		let nh = try provider.hash(Data()).count
		let kp = try Self.makeKeyPackage(suite: suite, nh: nh)
		let commitLeaf = try Self.makeLeaf(
			source: .commit(parentHash: Data(repeating: 0x77, count: nh)),
			placement: .inGroup(
				groupID: Data([0xAA]), leafIndex: MLS.LeafIndex(value: 0)),
			nh: nh, suite: suite, proof: nil)
		let pathNode = Slim.UpdatePathNode(
			encryptionKeyRef: Slim.HPKEPublicKeyRef(Data(repeating: 0x88, count: nh)),
			encryptedPathSecretRefs: [
				Slim.HPKECiphertextRef(Data(repeating: 0x99, count: nh))
			])
		let path = Slim.UpdatePath(leafNode: commitLeaf, nodes: [pathNode])
		let nodeBytes = Array(try pathNode.mlsEncoded())
		let expectedPath =
			(try commitLeaf.mlsEncoded())
			+ Data(Self.varintPrefix(nodeBytes.count) + nodeBytes)
		#expect(try path.mlsEncoded() == expectedPath)
		#expect(try Slim.UpdatePath(mlsEncoded: expectedPath) == path)

		let propRef = Slim.ProposalOrRef.reference(
			MLS.HashReference(Data(repeating: 0xBB, count: nh)))
		let proposals: [Slim.ProposalOrRef] = [.proposal(.add(kp)), propRef]
		let propBytes =
			Array(try Slim.ProposalOrRef.proposal(.add(kp)).mlsEncoded())
			+ Array(try propRef.mlsEncoded())
		let expectedCommit =
			Data(Self.varintPrefix(propBytes.count) + propBytes + [0x01])
			+ expectedPath

		let commit = Slim.Commit(proposals: proposals, path: path)
		#expect(try commit.mlsEncoded() == expectedCommit)
		#expect(try Slim.Commit(mlsEncoded: expectedCommit) == commit)
	}

	@Test(
		"SlimUpdatePathNode is a key ref then a vector of ciphertext refs",
		arguments: Fixture.suites)
	func updatePathNodeKnownAnswer(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		let nh = try provider.hash(Data()).count
		let keyBytes = [UInt8](repeating: 0x11, count: nh)
		let ct1Bytes = [UInt8](repeating: 0x22, count: nh)
		let ct2Bytes = [UInt8](repeating: 0x33, count: nh)
		let node = Slim.UpdatePathNode(
			encryptionKeyRef: Slim.HPKEPublicKeyRef(Data(keyBytes)),
			encryptedPathSecretRefs: [
				Slim.HPKECiphertextRef(Data(ct1Bytes)),
				Slim.HPKECiphertextRef(Data(ct2Bytes)),
			])
		let ct1Encoded = Self.varintPrefix(nh) + ct1Bytes
		let ct2Encoded = Self.varintPrefix(nh) + ct2Bytes
		let vectorBody = ct1Encoded + ct2Encoded
		let expected = Data(
			Self.varintPrefix(nh) + keyBytes + Self.varintPrefix(vectorBody.count)
				+ vectorBody)
		#expect(try node.mlsEncoded() == expected)
		#expect(try Slim.UpdatePathNode(mlsEncoded: expected) == node)
	}

	@Test("SlimFramedContent bytes for application content")
	func framedContentKnownAnswer() throws {
		let fc = Slim.FramedContent(
			groupID: Data([0xAA, 0xBB]),
			epoch: 3,
			sender: .member(MLS.LeafIndex(value: 1)),
			authenticatedData: Data([0xCC]),
			content: .application(Data([0xDD, 0xEE])))
		let expected = Data([
			0x02, 0xAA, 0xBB,  // group_id
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,  // epoch 3
			0x01, 0x00, 0x00, 0x00, 0x01,  // sender = member(1)
			0x01, 0xCC,  // authenticated_data
			0x01, 0x02, 0xDD, 0xEE,  // content_type = application, application_data
		])
		#expect(try fc.mlsEncoded() == expected)
		#expect(try Slim.FramedContent(mlsEncoded: expected) == fc)
	}

	@Test("SlimFramedContent round-trips for application, proposal and commit")
	func framedContentRoundTripsEachContentType() throws {
		let items: [Slim.FramedContent] = [
			Slim.FramedContent(
				groupID: Data([0x01]), epoch: 0,
				sender: .member(MLS.LeafIndex(value: 0)),
				authenticatedData: Data([0x02]),
				content: .application(Data([0x03, 0x04]))),
			Slim.FramedContent(
				groupID: Data([0x01]), epoch: 1, sender: .external(2),
				authenticatedData: Data(),
				content: .proposal(.remove(MLS.LeafIndex(value: 1)))),
			Slim.FramedContent(
				groupID: Data([0x01]), epoch: 2, sender: .newMemberCommit,
				authenticatedData: Data([0x05]),
				content: .commit(
					Slim.Commit(
						proposals: [
							.reference(
								MLS.HashReference(
									Data(
										repeating: 0xAA,
										count: 32)))
						],
						path: nil))),
		]
		for item in items {
			let bytes = try item.mlsEncoded()
			let decoded = try Slim.FramedContent(mlsEncoded: bytes)
			#expect(decoded == item)
			#expect(try decoded.mlsEncoded() == bytes)
		}
	}

	@Test("an unknown content type is rejected")
	func unknownContentTypeRejected() throws {
		for badType: UInt8 in [0, 4] {
			let bytes = Data([
				0x01, 0xAA, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
				0x03, 0x00, badType, 0x00,
			])
			#expect(
				throws: MLS.WireError.unknownContentType(
					MLS.ContentType(id: badType))
			) {
				_ = try Slim.FramedContent(mlsEncoded: bytes)
			}
			#expect(
				throws: MLS.WireError.unknownContentType(
					MLS.ContentType(id: badType))
			) {
				_ = try Slim.PrivateMessageContent.decode(
					Data([0x00, 0x01, 0x01, 0x01, 0xAA]),
					contentType: MLS.ContentType(id: badType))
			}
		}
	}

	@Test("a member public message is content, auth data, then membership tag")
	func publicMessageKnownAnswer() throws {
		let fc = Slim.FramedContent(
			groupID: Data([0xAA]),
			epoch: 1,
			sender: .member(MLS.LeafIndex(value: 2)),
			authenticatedData: Data([0xBB]),
			content: .proposal(.remove(MLS.LeafIndex(value: 1))))
		let auth = Slim.FramedContentAuthData(
			signature: .signatureRef(Slim.SignatureRef(Data([0x11, 0x22]))),
			confirmationTag: nil)
		let tag = MLS.MembershipTag(Data([0xEE, 0xFF]))
		let msg = Slim.PublicMessage(content: fc, auth: auth, membershipTag: tag)

		let expected = Data([
			0x01, 0xAA, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
			0x01, 0x00, 0x00, 0x00, 0x02, 0x01, 0xBB,
			0x02, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01,  // proposal(remove(1))
			0x01, 0x02, 0x02, 0x11, 0x22,  // auth: present, signature_ref
			0x02, 0xEE, 0xFF,  // membership_tag
		])
		#expect(try msg.mlsEncoded() == expected)
		#expect(try Slim.PublicMessage(mlsEncoded: expected) == msg)
	}

	@Test("a public message carries a membership tag exactly for member senders")
	func publicMessageMembershipTagFollowsSender() throws {
		let auth = Slim.FramedContentAuthData(
			signature: .signatureRef(Slim.SignatureRef(Data([0x11, 0x22]))),
			confirmationTag: nil)
		let memberContent = Slim.FramedContent(
			groupID: Data([0xAA]), epoch: 1,
			sender: .member(MLS.LeafIndex(value: 0)),
			authenticatedData: Data(),
			content: .proposal(.remove(MLS.LeafIndex(value: 1))))
		#expect(throws: MLS.FramingError.membershipTagMissing) {
			_ = try Slim.PublicMessage(
				content: memberContent, auth: auth, membershipTag: nil
			).mlsEncoded()
		}

		let extraTag = MLS.MembershipTag(Data([0xEE, 0xFF]))
		let nonMemberSenders: [MLS.Sender] = [
			.external(0), .newMemberProposal, .newMemberCommit,
		]
		for sender in nonMemberSenders {
			let fc = Slim.FramedContent(
				groupID: Data([0xAA]), epoch: 1, sender: sender,
				authenticatedData: Data(),
				content: .proposal(.remove(MLS.LeafIndex(value: 1))))
			let withoutTag = Slim.PublicMessage(
				content: fc, auth: auth, membershipTag: nil)
			let withExtraTag = Slim.PublicMessage(
				content: fc, auth: auth, membershipTag: extraTag)
			let encoded = try withExtraTag.mlsEncoded()
			#expect(encoded == (try withoutTag.mlsEncoded()))
			#expect(try Slim.PublicMessage(mlsEncoded: encoded) == withoutTag)
		}
	}

	@Test("private message content round-trips with padding")
	func privateContentPaddingRoundTrips() throws {
		let contents: [Slim.Content] = [
			.application(Data([0x11, 0x22, 0x33])),
			.proposal(.remove(MLS.LeafIndex(value: 2))),
			.commit(Slim.Commit(proposals: [], path: nil)),
		]
		for content in contents {
			let auth = Slim.FramedContentAuthData(
				signature: .signature(Slim.Signature(Data([0x44, 0x55]))),
				confirmationTag: content.contentType == .commit
					? MLS.ConfirmationTag(Data([0x66, 0x77])) : nil)
			let pmc = Slim.PrivateMessageContent(content: content, auth: auth)
			let unpadded = try pmc.encode(paddingLength: 0)
			for padLen in [0, 1, 17] {
				let padded = try pmc.encode(paddingLength: padLen)
				#expect(padded.count == unpadded.count + padLen)
				let decoded = try Slim.PrivateMessageContent.decode(
					padded, contentType: content.contentType)
				#expect(decoded == pmc)
				#expect(try decoded.encode(paddingLength: padLen) == padded)
			}
		}
	}

	@Test("private content is the body, then auth data, then zero padding")
	func privateContentKnownAnswer() throws {
		let pmc = Slim.PrivateMessageContent(
			content: .application(Data([0xAA, 0xBB])),
			auth: Slim.FramedContentAuthData(
				signature: .signature(Slim.Signature(Data([0x11, 0x22]))),
				confirmationTag: nil))
		let expected = Data([
			0x02, 0xAA, 0xBB,  // application_data (no ContentType prefix)
			0x01, 0x01, 0x02, 0x11, 0x22,  // auth: present, inline signature
			0x00, 0x00, 0x00,  // 3 bytes zero padding
		])
		#expect(try pmc.encode(paddingLength: 3) == expected)
		#expect(
			try Slim.PrivateMessageContent.decode(expected, contentType: .application)
				== pmc)
	}

	@Test("non-zero padding is rejected")
	func privateContentRejectsNonZeroPadding() throws {
		let pmc = Slim.PrivateMessageContent(
			content: .application(Data([0xAA])),
			auth: Slim.FramedContentAuthData(
				signature: .signature(Slim.Signature(Data([0x11]))),
				confirmationTag: nil))
		let unpadded = try pmc.encode(paddingLength: 0)
		#expect(throws: MLS.FramingError.paddingNotZero) {
			_ = try Slim.PrivateMessageContent.decode(
				unpadded + Data([0x00, 0x01, 0x00]), contentType: .application)
		}
	}

	@Test("authenticated content with a non-slim-framing wire format is rejected")
	func authenticatedContentRejectsNonSlimWireFormat() throws {
		let fc = Slim.FramedContent(
			groupID: Data([0xAA]), epoch: 1, sender: .external(0),
			authenticatedData: Data(), content: .application(Data([0xBB])))
		let auth = Slim.FramedContentAuthData(
			signature: .signatureRef(Slim.SignatureRef(Data([0x11]))),
			confirmationTag: nil)
		let badFormats: [MLS.WireFormat] = [
			.publicMessage, .privateMessage, .welcome, .groupInfo, .keyPackage,
			Slim.Draft01.WireFormat.welcome, Slim.Draft01.WireFormat.keyPackage,
			Slim.Draft01.WireFormat.groupInfo, MLS.WireFormat(id: 0xFFFF),
		]
		for wf in badFormats {
			let ac = Slim.AuthenticatedContent(
				wireFormat: wf, content: fc, auth: auth)
			#expect(throws: MLS.WireError.unknownWireFormat(wf)) {
				_ = try ac.mlsEncoded()
			}
			var writer = MLS.Writer()
			try writer.encode(wf)
			try writer.encode(fc)
			try auth.encode(contentType: .application, in: .clear, to: &writer)
			#expect(throws: MLS.WireError.unknownWireFormat(wf)) {
				_ = try Slim.AuthenticatedContent(mlsEncoded: writer.data)
			}
		}
	}

	@Test("authenticated content is wire format, framed content, then auth data")
	func authenticatedContentKnownAnswer() throws {
		let fc = Slim.FramedContent(
			groupID: Data([0xAA]), epoch: 1, sender: .external(0),
			authenticatedData: Data(), content: .application(Data([0xBB])))
		let auth = Slim.FramedContentAuthData(
			signature: .signatureRef(Slim.SignatureRef(Data([0x11, 0x22]))),
			confirmationTag: nil)
		let ac = Slim.AuthenticatedContent(
			wireFormat: Slim.Draft01.WireFormat.publicMessage,
			content: fc, auth: auth)
		let expected = Data([
			0x00, 0x0A,  // mls_slim_public_message
			0x01, 0xAA, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
			0x02, 0x00, 0x00, 0x00, 0x00, 0x00,  // sender external(0), empty aad
			0x01, 0x01, 0xBB,  // application([0xBB])
			0x01, 0x02, 0x02, 0x11, 0x22,  // auth: present, signature_ref
		])
		#expect(try ac.mlsEncoded() == expected)
		#expect(try Slim.AuthenticatedContent(mlsEncoded: expected) == ac)
	}

	@Test(
		"slim public framing requires a signature_ref and slim private framing an inline signature"
	)
	func authenticatedContentEnvelopeFollowsWireFormat() throws {
		let fc = Slim.FramedContent(
			groupID: Data([0xAA]), epoch: 1,
			sender: .member(MLS.LeafIndex(value: 0)),
			authenticatedData: Data(), content: .application(Data([0xBB])))
		let refAuth = Slim.FramedContentAuthData(
			signature: .signatureRef(Slim.SignatureRef(Data([0x11, 0x22]))),
			confirmationTag: nil)
		let sigAuth = Slim.FramedContentAuthData(
			signature: .signature(Slim.Signature(Data([0x33, 0x44]))),
			confirmationTag: nil)

		let pubOK = Slim.AuthenticatedContent(
			wireFormat: Slim.Draft01.WireFormat.publicMessage,
			content: fc, auth: refAuth)
		let pubBytes = try pubOK.mlsEncoded()
		#expect(try Slim.AuthenticatedContent(mlsEncoded: pubBytes) == pubOK)

		let privOK = Slim.AuthenticatedContent(
			wireFormat: Slim.Draft01.WireFormat.privateMessage,
			content: fc, auth: sigAuth)
		let privBytes = try privOK.mlsEncoded()
		#expect(try Slim.AuthenticatedContent(mlsEncoded: privBytes) == privOK)

		let pubBad = Slim.AuthenticatedContent(
			wireFormat: Slim.Draft01.WireFormat.publicMessage,
			content: fc, auth: sigAuth)
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signatureRef)) {
			_ = try pubBad.mlsEncoded()
		}
		var rawPubBad = MLS.Writer()
		try rawPubBad.encode(Slim.Draft01.WireFormat.publicMessage)
		try rawPubBad.encode(fc)
		try sigAuth.encode(contentType: .application, in: .encrypted, to: &rawPubBad)
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signatureRef)) {
			_ = try Slim.AuthenticatedContent(mlsEncoded: rawPubBad.data)
		}

		let privBad = Slim.AuthenticatedContent(
			wireFormat: Slim.Draft01.WireFormat.privateMessage,
			content: fc, auth: refAuth)
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signature)) {
			_ = try privBad.mlsEncoded()
		}
		var rawPrivBad = MLS.Writer()
		try rawPrivBad.encode(Slim.Draft01.WireFormat.privateMessage)
		try rawPrivBad.encode(fc)
		try refAuth.encode(contentType: .application, in: .clear, to: &rawPrivBad)
		#expect(throws: Slim.WireRuleError.wrongSignatureType(required: .signature)) {
			_ = try Slim.AuthenticatedContent(mlsEncoded: rawPrivBad.data)
		}
	}

	@Test("the TBS includes the group context only for senders that bind it")
	func toBeSignedBindsContextOnlyForMemberSenders() throws {
		let ctx = MLS.GroupContext(
			version: .mls10,
			cipherSuite: .init(id: 0x0001),
			groupID: Data([0xAA]),
			epoch: 1,
			treeHash: Data([0x11, 0x22]),
			confirmedTranscriptHash: Data([0x33, 0x44]),
			extensions: [Slim.slimMLSExtension])
		let ctxBytes = try ctx.mlsEncoded()
		let senders: [(MLS.Sender, Bool)] = [
			(.member(MLS.LeafIndex(value: 0)), true),
			(.newMemberCommit, true),
			(.external(1), false),
			(.newMemberProposal, false),
		]
		for wf in [
			Slim.Draft01.WireFormat.publicMessage,
			Slim.Draft01.WireFormat.privateMessage,
		] {
			let wfByte = UInt8(wf.id & 0xFF)
			for (sender, expectsContext) in senders {
				let fc = Slim.FramedContent(
					groupID: Data([0xAA]), epoch: 1, sender: sender,
					authenticatedData: Data(),
					content: .application(Data([0xBB])))
				let sc = try fc.signedContent(wireFormat: wf, groupContext: ctx)
				let tbs = try sc.toBeSigned()
				let prefix =
					Data([0x00, 0x01, 0x00, wfByte]) + (try fc.mlsEncoded())
				#expect(tbs == (expectsContext ? prefix + ctxBytes : prefix))
			}
		}
	}

	@Test("the TBM is the TBS followed by the slim auth data bytes")
	func toBeMACedIsTBSThenSlimAuthData() throws {
		let ctx = MLS.GroupContext(
			version: .mls10,
			cipherSuite: .init(id: 0x0001),
			groupID: Data([0xAA]),
			epoch: 1,
			treeHash: Data([0x11]),
			confirmedTranscriptHash: Data([0x22]),
			extensions: [Slim.slimMLSExtension])
		let fc = Slim.FramedContent(
			groupID: Data([0xAA]), epoch: 1,
			sender: .member(MLS.LeafIndex(value: 0)),
			authenticatedData: Data(),
			content: .commit(Slim.Commit(proposals: [], path: nil)))
		let auth = Slim.FramedContentAuthData(
			signature: .signatureRef(Slim.SignatureRef(Data([0x55, 0x66]))),
			confirmationTag: MLS.ConfirmationTag(Data([0x77, 0x88])))
		let authBytes = try Self.encodeAuth(auth, contentType: .commit, in: .clear)
		let sc = try fc.signedContent(
			wireFormat: Slim.Draft01.WireFormat.publicMessage, groupContext: ctx)
		let tbm = try sc.toBeMACed(encodedAuthData: authBytes)
		let expected =
			Data([
				0x00, 0x01, 0x00, 0x0A,
				0x01, 0xAA, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
				0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
				0x03, 0x00, 0x00,
			]) + (try ctx.mlsEncoded())
			+ Data([0x01, 0x02, 0x02, 0x55, 0x66, 0x02, 0x77, 0x88])
		#expect(tbm == expected)
	}

	@Test("the confirmed transcript hash input is wire format and content only")
	func confirmedTranscriptHashInputOmitsSignature() throws {
		let fc = Slim.FramedContent(
			groupID: Data([0xAA]), epoch: 1,
			sender: .member(MLS.LeafIndex(value: 0)),
			authenticatedData: Data([0xCC]),
			content: .commit(Slim.Commit(proposals: [], path: nil)))
		let contentBytes = Data([
			0x01, 0xAA, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
			0x01, 0x00, 0x00, 0x00, 0x00,
			0x01, 0xCC,
			0x03, 0x00, 0x00,
		])
		let cases: [(MLS.WireFormat, Slim.SignatureOrRef)] = [
			(
				Slim.Draft01.WireFormat.publicMessage,
				.signatureRef(Slim.SignatureRef(Data([0x55, 0x66])))
			),
			(
				Slim.Draft01.WireFormat.privateMessage,
				.signature(Slim.Signature(Data([0x55, 0x66])))
			),
		]
		for (wf, sig) in cases {
			let auth = Slim.FramedContentAuthData(
				signature: sig,
				confirmationTag: MLS.ConfirmationTag(Data([0x77, 0x88])))
			let ac = Slim.AuthenticatedContent(wireFormat: wf, content: fc, auth: auth)
			let expected = Data([0x00, UInt8(wf.id & 0xFF)]) + contentBytes
			#expect(try ac.confirmedTranscriptHashInput() == expected)
		}
	}

	@Test(
		"a proposal ref is RefHash over the encoded authenticated content",
		arguments: Fixture.suites)
	func proposalRefKnownAnswer(suite: MLS.CipherSuite) throws {
		let expectedHex =
			switch suite.id {
			case 0x0001:
				"ae3159e038fe304ae05ce36a1ce238afc877cce1e914363a827a6ac7ee686f7c"
			case 0x0007:
				"36161add2afd35b1f644d75b0c7b76b1939f739113a733f1af96789abf40442d2b8131c69ca15b56495438cf35430931"
			case 0x0005:
				"0e7f5e328702b8bbb3d34ad19dcc6f3768709696ff738309bf4b4452efa54f8c5a28772fd67cd66d9e48a117f2364432836694e1a6b7a4f4907123e760b34a7d"
			default:
				fatalError("unexpected suite \(suite)")
			}
		let provider = try Fixture.provider(suite)
		let fc = Slim.FramedContent(
			groupID: Data([0xAA]), epoch: 1, sender: .external(0),
			authenticatedData: Data(),
			content: .proposal(.remove(MLS.LeafIndex(value: 1))))
		let auth = Slim.FramedContentAuthData(
			signature: .signatureRef(Slim.SignatureRef(Data([0x11, 0x22]))),
			confirmationTag: nil)
		let ac = Slim.AuthenticatedContent(
			wireFormat: Slim.Draft01.WireFormat.publicMessage,
			content: fc, auth: auth)
		let expectedACBytes = Data([
			0x00, 0x0A, 0x01, 0xAA,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
			0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x02, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01,
			0x01, 0x02, 0x02, 0x11, 0x22,
		])
		#expect(try ac.mlsEncoded() == expectedACBytes)
		#expect(try ac.proposalRef(provider).data == Data(hex: expectedHex))
	}
}
