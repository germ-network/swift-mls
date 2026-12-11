import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSVocabulary
import Testing

@testable import MLSProfileSlim

/// -01 §9.4's single-signature construction: a member's path commit with an
/// unchanged signature key carries no framing signature, and its path leaf
/// binds the framed commit through an OuterUpdateHash.
@Suite struct SingleSignatureTests {
	@Test("SlimFramedContentTBH encodes byte for byte, without the path leaf")
	func toBeHashedBytes() throws {
		func framed(leaf: MLS.Slim.LeafNode) throws -> MLS.Slim.FramedContent {
			MLS.Slim.FramedContent(
				groupID: Data([0x47]), epoch: 5,
				sender: .member(MLS.LeafIndex(value: 1)),
				authenticatedData: Data([0xA1]),
				content: .commit(
					MLS.Slim.Commit(
						proposals: [
							.proposal(.remove(MLS.LeafIndex(value: 2)))
						],
						path: MLS.Slim.UpdatePath(
							leafNode: leaf,
							nodes: [
								MLS.Slim.UpdatePathNode(
									encryptionKeyRef: MLS.Slim
										.Ref(
											Data([
												0xC1,
												0xC2,
											])),
									encryptedPathSecretRefs: [
										MLS.Slim.Ref(
											Data([
												0xD1,
												0xD2,
											]))
									])
							]))))
		}
		let context = MLS.GroupContext(
			version: .mls10, cipherSuite: .init(id: 0x0001), groupID: Data([0x48]),
			epoch: 4, treeHash: Data([0xAA, 0xBB]),
			confirmedTranscriptHash: Data([0xCC, 0xDD]), extensions: [])
		// mls10, wire_format 0x000A, group_id, epoch, sender, authenticated_data,
		// commit, one remove proposal, present path with one node, GroupContext.
		let expected = Data(
			hex:
				"0001" + "000A" + "0147" + "0000000000000005" + "0100000001"
				+ "01A1"
				+ "03" + "07" + "01" + "0003" + "00000002" + "01" + "07"
				+ "02C1C2" + "03" + "02D1D2" + "0001" + "0001" + "0148"
				+ "0000000000000004" + "02AABB" + "02CCDD" + "00")

		let leaf = try LeafNodeTests.leaf(LeafNodeTests.commitSource)
		let bytes = try MLS.Slim.OuterUpdateHash.toBeHashed(
			for: framed(leaf: leaf),
			wireFormat: MLS.Slim.Draft01.WireFormat.publicMessage, groupContext: context
		)
		#expect(bytes == expected)

		let otherLeaf = try LeafNodeTests.leaf(.update)
		#expect(
			try MLS.Slim.OuterUpdateHash.toBeHashed(
				for: framed(leaf: otherLeaf),
				wireFormat: MLS.Slim.Draft01.WireFormat.publicMessage,
				groupContext: context) == expected)
	}

	typealias Slim = MLS.Slim

	private func publicMessage(_ sent: Fixture.Sent) throws -> Slim.PublicMessage {
		guard case .publicMessage(let message) = sent.message else {
			throw Fixture.Failure("not a public message")
		}
		return message
	}

	/// The content and auth of `sent`, opened by `receiver` when private.
	private func opened(
		_ sent: Fixture.Sent, by receiver: Slim.Group, _ member: Fixture.Member
	) throws -> (framed: Slim.FramedContent, auth: Slim.FramedContentAuthData) {
		switch sent.message {
		case .publicMessage(let message): return (message.content, message.auth)
		case .privateMessage(let message):
			let content = try Fixture.openedContent(receiver, member, message)
			return (
				Slim.FramedContent(
					groupID: receiver.context.groupID,
					epoch: receiver.context.epoch,
					sender: .member(MLS.LeafIndex(value: 0)),
					authenticatedData: Data(),
					content: content.content), content.auth
			)
		default: throw Fixture.Failure("not a commit message")
		}
	}

	private func pathLeaf(_ framed: Slim.FramedContent) throws -> Slim.LeafNode {
		guard case .commit(let commit) = framed.content, let path = commit.path else {
			throw Fixture.Failure("no path")
		}
		return path.leafNode
	}

	private func component(
		_ id: MLS.Extensions.ComponentID, of leaf: Slim.LeafNode
	) throws -> Data? {
		let ext = try #require(leaf.extensions.first { $0.type == appDataDictionaryType })
		return try MLS.Extensions.AppDataDictionary(mlsEncoded: ext.data).components[id]
	}

	private func wireFormat(_ framing: Slim.Envelope) -> MLS.WireFormat {
		framing.wireFormat
	}

	/// `Encode(SlimFramedContentTBH)`'s hash for `framed` sent in `group`.
	private func expectedHash(
		_ framed: Slim.FramedContent, framing: Slim.Envelope, group: Slim.Group,
		_ member: Fixture.Member
	) throws -> Slim.OuterUpdateHash {
		try Slim.OuterUpdateHash.compute(
			for: framed, wireFormat: framing.wireFormat, groupContext: group.context,
			using: member.provider)
	}

	/// `alice`, `bob` and `carol` at epoch 2, each with their group.
	private func trio() throws -> (
		alice: Fixture.Member, bob: Fixture.Member, carol: Fixture.Member,
		a: Slim.Group, b: Slim.Group, c: Slim.Group
	) {
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(identity: "carol")
		let adding = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier)
		return (
			alice, bob, carol, adding.after,
			try Fixture.receive(b, bob, adding).applied,
			try Fixture.join(carol, adding, at: 2)
		)
	}

	private func isSignatureFailure(_ error: (any Error)?) -> Bool {
		if let error = error as? MLS.CryptoError, case .signatureVerificationFailed = error
		{
			return true
		}
		return false
	}

	/// Receiving `forged` at `receiver` fails with `error`: thrown for a public
	/// message, a rejection for a private one.
	private func expectRejected(
		_ matches: (any Error) -> Bool,
		_ forged: (message: Slim.Message, carrier: Slim.LargeObjectCarrier),
		at receiver: Slim.Group, _ member: Fixture.Member
	) throws {
		switch forged.message {
		case .publicMessage:
			do {
				_ = try Fixture.receive(
					receiver, member, forged.message, carrier: forged.carrier)
				Issue.record("commit was not rejected")
			} catch { #expect(matches(error), "unexpected error \(error)") }
		default:
			let received = try Fixture.receive(
				receiver, member, forged.message, carrier: forged.carrier)
			let error = try #require(received.rejection)
			#expect(matches(error), "unexpected rejection \(error)")
		}
	}

	private func expectRejected<E: Error & Equatable>(
		_ error: E,
		_ forged: (message: Slim.Message, carrier: Slim.LargeObjectCarrier),
		at receiver: Slim.Group, _ member: Fixture.Member
	) throws {
		try expectRejected({ ($0 as? E) == error }, forged, at: receiver, member)
	}

	@Test("a path commit with an unchanged signature key omits the framing signature")
	func pathCommitOmitsFramingSignature() throws {
		for framing in [Slim.Envelope.clear, .encrypted] {
			let (alice, bob, a, b) = try Fixture.pair(framing: framing)
			let sent = try Fixture.commit(a, alice, framing: framing)
			let (framed, auth) = try opened(sent, by: b, bob)
			#expect(auth.signature == nil)
			#expect(auth.confirmationTag != nil)
			#expect(sent.carrier.signatures.count == 1)
			let leaf = try pathLeaf(framed)
			#expect(
				try leaf.outerUpdateHash()
					== expectedHash(framed, framing: framing, group: a, alice))
			let received = try Fixture.receive(b, bob, sent).applied
			#expect(received.context == sent.after.context)
		}
	}

	@Test("a pathless commit keeps its framing signature")
	func pathlessCommitKeepsFramingSignature() throws {
		for framing in [Slim.Envelope.clear, .encrypted] {
			let (alice, bob, a, b) = try Fixture.pair(framing: framing)
			let carol = try Fixture.member(identity: "carol")
			let sent = try Fixture.commit(
				a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier,
				path: false, framing: framing)
			let (_, auth) = try opened(sent, by: b, bob)
			switch (framing, auth.signature) {
			case (.clear, .signatureRef(let ref)):
				#expect(
					try sent.carrier.signatures.contains {
						try Slim.SignatureRef.compute(
							for: $0, using: alice.provider)
							== ref
					})
			case (.encrypted, .signature): break
			default: throw Fixture.Failure("no framing signature")
			}
			#expect(
				try Fixture.receive(b, bob, sent).applied.context
					== sent.after.context)
		}
	}

	@Test(
		"a commit that rotates the signature key keeps its framing signature and no OuterUpdateHash"
	)
	func rotatingCommitKeepsFramingSignature() throws {
		for framing in [Slim.Envelope.clear, .encrypted] {
			let (alice, bob, a, b) = try Fixture.pair(framing: framing)
			// The leaf being replaced already carries an OuterUpdateHash.
			let first = try Fixture.commit(a, alice, framing: framing)
			let firstLeaf = try pathLeaf(try opened(first, by: b, bob).framed)
			#expect(
				try component(
					Slim.Draft01.ComponentID.outerUpdateHash, of: firstLeaf)
					!= nil)
			let b2 = try Fixture.receive(b, bob, first).applied
			let (identity, sign) = try Fixture.rotation(alice)
			let sent = try Fixture.commit(
				first.after, alice, framing: framing, newIdentity: identity,
				sign: sign)
			let (framed, auth) = try opened(sent, by: b2, bob)
			#expect(auth.signature != nil)
			let leaf = try pathLeaf(framed)
			#expect(
				try component(Slim.Draft01.ComponentID.outerUpdateHash, of: leaf)
					== nil)
			#expect(throws: Slim.WireRuleError.invalidOuterUpdateHash) {
				try leaf.outerUpdateHash()
			}
			#expect(
				try Fixture.receive(b2, bob, sent).applied.context
					== sent.after.context)
		}
	}

	@Test("three members process a single-signature commit, public and private")
	func threeMemberRoundTrip() throws {
		for framing in [Slim.Envelope.clear, .encrypted] {
			let (alice, bob, carol, a, b, c) = try trio()
			let sent = try Fixture.commit(a, alice, framing: framing)
			#expect(try opened(sent, by: b, bob).auth.signature == nil)
			let atBob = try Fixture.receive(b, bob, sent).applied
			let atCarol = try Fixture.receive(c, carol, sent).applied
			#expect(atBob.context == sent.after.context)
			#expect(atCarol.context == sent.after.context)

			let fromCarol = try Fixture.commit(atCarol, carol, framing: framing)
			let aliceAfter = try Fixture.receive(sent.after, alice, fromCarol).applied
			let bobAfter = try Fixture.receive(atBob, bob, fromCarol).applied
			#expect(aliceAfter.context == fromCarol.after.context)
			#expect(bobAfter.context == fromCarol.after.context)
		}
	}

	@Test("an Update proposal does not carry the previous commit's OuterUpdateHash")
	func updateProposalDropsOuterUpdateHash() throws {
		let (_, bob, _, b) = try Fixture.pair()
		let committed = try Fixture.commit(b, bob)
		let leaf = try pathLeaf(opened(committed, by: b, bob).framed)
		_ = try leaf.outerUpdateHash()

		let keys = try bob.provider.hpkeGenerateKeyPair()
		let proposed = try committed.after.proposingUpdate(
			bob.provider, encryptionKey: keys, sign: bob.sign, framing: .clear
		).output
		guard case .update(let updateLeaf) = proposed.verified.proposal else {
			throw Fixture.Failure("not an update proposal")
		}
		#expect(
			try component(Slim.Draft01.ComponentID.outerUpdateHash, of: updateLeaf)
				== nil)
	}

	@Test("an altered ciphertext ref fails the OuterUpdateHash check")
	func alteredCiphertextRefFailsHashCheck() throws {
		for sending in [Slim.Envelope.clear, .encrypted] {
			let (alice, bob, _, a, b, _) = try trio()
			let sent = try Fixture.commit(a, alice)
			func swapped(_ draft: inout Fixture.Draft) {
				var commit = draft.commit
				let refs = commit.path!.nodes.map(\.encryptedPathSecretRefs)
				commit.path!.nodes[0].encryptedPathSecretRefs = refs[1]
				commit.path!.nodes[1].encryptedPathSecretRefs = refs[0]
				draft.commit = commit
			}
			func forgery(
				swappingBeforeReseal: Bool
			) throws -> (message: Slim.Message, carrier: Slim.LargeObjectCarrier) {
				let edit: (inout Fixture.Draft) throws -> Void = {
					if swappingBeforeReseal {
						swapped(&$0)
					} else {
						$0.afterReseal = { swapped(&$0) }
					}
				}
				return sending == .clear
					? try Fixture.publicForgery(sent, alice, edit)
					: try Fixture.privateForgery(sent, alice, edit)
			}
			// The leaf's hash covers the unedited commit under this wire format,
			// so the swap alone breaks the check.
			try expectRejected(
				{ isSignatureFailure($0) }, forgery(swappingBeforeReseal: false),
				at: b, bob)

			// Re-sealing the leaf over the altered commit passes the hash check;
			// the commit is rejected for something else.
			let resealed = try forgery(swappingBeforeReseal: true)
			let received = try Fixture.receive(
				b, bob, resealed.message, carrier: resealed.carrier)
			#expect(received.rejection != nil)
			#expect(!isSignatureFailure(received.rejection))
		}
	}

	@Test("an OuterUpdateHash over another wire_format fails the check")
	func hashOverOtherWireFormatFails() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice, framing: .clear)
		let forged = try Fixture.privateForgery(sent, alice) { $0.resealsLeaf = false }
		try expectRejected({ isSignatureFailure($0) }, forged, at: b, bob)
	}

	@Test("a missing or duplicated OuterUpdateHash is rejected")
	func invalidOuterUpdateHashRejected() throws {
		let hash = try Slim.OuterUpdateHash(Data(repeating: 1, count: 32)).mlsEncoded()
		let id = Slim.Draft01.ComponentID.outerUpdateHash.rawValue
		let variants: [[MLS.Extension]] = try [
			[],
			[Fixture.appDataExtension([])],
			[Fixture.appDataExtension([(id, hash), (id, hash)])],
			[Fixture.appDataExtension([(id, Data([0x05]))])],
		]
		for sending in [Slim.Envelope.clear, .encrypted] {
			for extensions in variants {
				let (alice, bob, a, b) = try Fixture.pair()
				let sent = try Fixture.commit(a, alice)
				let edit: (inout Fixture.Draft) throws -> Void = {
					let original = try #require($0.commit.path).leafNode
					let leaf = try Fixture.signedLeaf(
						alice.signer, source: original.source,
						placement: .inGroup(
							groupID: a.context.groupID,
							leafIndex: MLS.LeafIndex(value: 0)),
						extensions: extensions)
					var commit = $0.commit
					commit.path?.leafNode = leaf.leaf
					$0.commit = commit
					$0.add(leaf.objects)
					$0.resealsLeaf = false
				}
				let forged =
					sending == .clear
					? try Fixture.publicForgery(sent, alice, edit)
					: try Fixture.privateForgery(sent, alice, edit)
				try expectRejected(
					Slim.WireRuleError.invalidOuterUpdateHash, forged, at: b,
					bob)
			}
		}
	}

	@Test("a framing signature on a single-signature commit is rejected")
	func unexpectedFramingSignatureRejected() throws {
		for sending in [Slim.Envelope.clear, .encrypted] {
			let (alice, bob, a, b) = try Fixture.pair()
			let sent = try Fixture.commit(a, alice)
			let forged =
				sending == .clear
				? try Fixture.publicForgery(sent, alice, omitSignature: false)
				: try Fixture.privateForgery(sent, alice, omitSignature: false)
			try expectRejected(
				Slim.WireRuleError.commitSignatureUnexpected, forged, at: b, bob)

			// The iff rule is judged before the signature_ref resolves.
			if case .publicMessage(let message) = forged.message,
				case .signatureRef(let ref) = message.auth.signature
			{
				var carrier = forged.carrier
				carrier.signatures = try carrier.signatures.filter {
					try Slim.SignatureRef.compute(
						for: $0, using: alice.provider) != ref
				}
				try expectRejected(
					Slim.WireRuleError.commitSignatureUnexpected,
					(forged.message, carrier), at: b, bob)
			}
		}
	}

	@Test("a pathless commit without a framing signature is rejected")
	func missingFramingSignatureRejected() throws {
		for sending in [Slim.Envelope.clear, .encrypted] {
			let (alice, bob, a, b) = try Fixture.pair()
			let carol = try Fixture.member(identity: "carol")
			let sent = try Fixture.commit(
				a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier,
				path: false)
			let forged =
				sending == .clear
				? try Fixture.publicForgery(sent, alice, omitSignature: true)
				: try Fixture.privateForgery(sent, alice, omitSignature: true)
			try expectRejected(
				Slim.WireRuleError.commitSignatureMissing, forged, at: b, bob)
		}
	}

	@Test(
		"a commit whose leaf rotates the signature key without a framing signature is rejected"
	)
	func rotatedKeyWithoutFramingSignatureRejected() throws {
		for sending in [Slim.Envelope.clear, .encrypted] {
			let (alice, bob, a, b) = try Fixture.pair()
			let (identity, sign) = try Fixture.rotation(alice)
			let sent = try Fixture.commit(
				a, alice, newIdentity: identity, sign: sign)
			let forged =
				sending == .clear
				? try Fixture.publicForgery(sent, alice, omitSignature: true)
				: try Fixture.privateForgery(sent, alice, omitSignature: true)
			try expectRejected(
				Slim.WireRuleError.commitSignatureMissing, forged, at: b, bob)
		}
	}

	@Test("consecutive single-signature commits each carry their own OuterUpdateHash")
	func consecutiveSingleSignatureCommits() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		var (aliceGroup, bobGroup) = (a, b)
		var hashes: [Slim.OuterUpdateHash] = []
		for aliceSends in [true, false, true, true] {
			let sender = aliceSends ? alice : bob
			let receiver = aliceSends ? bob : alice
			let sent = try Fixture.commit(aliceSends ? aliceGroup : bobGroup, sender)
			let framed = try opened(
				sent, by: aliceSends ? bobGroup : aliceGroup, receiver
			)
			.framed
			let leaf = try pathLeaf(framed)
			let hash = try leaf.outerUpdateHash()
			let expected = try expectedHash(
				framed, framing: .clear, group: sent.before, sender)
			#expect(hash == expected)
			#expect(!hashes.contains(hash))
			hashes.append(hash)

			let entries = try #require(
				leaf.extensions.first { $0.type == appDataDictionaryType })
			let components = try MLS.Extensions.AppDataDictionary(
				mlsEncoded: entries.data
			)
			.components.keys.map(\.rawValue).sorted()
			#expect(
				components == [
					Slim.Draft01.ComponentID.outerKeyPackageHash.rawValue,
					Slim.Draft01.ComponentID.outerUpdateHash.rawValue,
				])

			let received = try Fixture.receive(
				aliceSends ? bobGroup : aliceGroup, receiver, sent
			).applied
			#expect(received.context == sent.after.context)
			if aliceSends {
				(aliceGroup, bobGroup) = (sent.after, received)
			} else {
				(bobGroup, aliceGroup) = (sent.after, received)
			}
		}
	}

	@Test("a held forged single-signature commit is rejected when retried")
	func heldForgedCommitRejectedOnRetry() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice)
		var leafRef: Slim.SignatureRef?
		let forged = try Fixture.privateForgery(sent, alice) {
			$0.afterReseal = {
				leafRef = $0.commit.path?.leafNode.signatureRef
				var commit = $0.commit
				commit.path?.nodes[0].encryptedPathSecretRefs = [
					Slim.HPKECiphertextRef(
						Data(repeating: 9, count: alice.provider.hashSize))
				]
				$0.commit = commit
			}
		}
		let heldRef = try #require(leafRef)
		var withheld = forged.carrier
		withheld.signatures = withheld.signatures.filter {
			(try? Slim.SignatureRef.compute(for: $0, using: alice.provider)) != heldRef
		}
		let first = try Fixture.receive(b, bob, forged.message, carrier: withheld)
		let held = try #require(first.unresolved)
		#expect(held.missing == [Slim.ReferenceID(heldRef)])

		let retried = try Fixture.outcome(
			try first.group.validating(
				bob.provider, held: held, carrier: forged.carrier,
				lifetimeCheck: .unchecked),
			first.group)
		#expect(isSignatureFailure(retried.rejection))
	}
}
