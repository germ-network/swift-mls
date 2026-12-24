import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import Testing

/// Application messages over the shared private-message mechanism.
@Suite struct ApplicationMessageTests {
	@Test(
		"a protected message unprotects at a peer with its sender, epoch and data")
	func protectUnprotectRoundTrip() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		var sender = a
		let message = try sender.protect(
			alice.provider, applicationData: Data("hello".utf8),
			authenticatedData: Data("aad".utf8), sign: alice.sign)
		var receiver = b
		let received = try receiver.unprotect(bob.provider, message: message)
		#expect(received.sender == MLS.LeafIndex(value: 0))
		#expect(received.epoch == 1)
		#expect(received.senderSignatureKey == alice.signer.publicKey)
		#expect(received.applicationData == Data("hello".utf8))
		#expect(received.authenticatedData == Data("aad".utf8))

		let reply = try receiver.protect(
			bob.provider, applicationData: Data("hi".utf8), sign: bob.sign)
		let adopted = try sender.unprotect(alice.provider, message: reply)
		#expect(adopted.sender == MLS.LeafIndex(value: 1))
		#expect(adopted.applicationData == Data("hi".utf8))
	}

	@Test(
		"an application message's framing signature is inline")
	func signatureIsInline() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		var sender = a
		let message = try sender.protect(
			alice.provider, applicationData: Data("hello".utf8), sign: alice.sign)
		let content = try Fixture.openedContent(b, bob, message)
		guard case .signature(let signature) = content.auth.signature else {
			throw Fixture.Failure("signature is a reference")
		}
		#expect(content.auth.confirmationTag == nil)
		let tbs = try MLS.Slim.FramedContent(
			groupID: b.context.groupID, epoch: 1,
			sender: .member(MLS.LeafIndex(value: 0)),
			authenticatedData: Data(), content: .application(Data("hello".utf8))
		).signedContent(
			wireFormat: MLS.Slim.Envelope.encrypted.wireFormat, groupContext: b.context
		).toBeSigned()
		#expect(
			try MLS.verifyWithLabel(
				alice.provider, publicKey: alice.signer.publicKey,
				label: "FramedContentTBS",
				content: tbs, signature: signature.data))
	}

	@Test(
		"the same message twice is rejected the second time")
	func replayRejected() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		var sender = a
		let message = try sender.protect(
			alice.provider, applicationData: Data("once".utf8), sign: alice.sign)
		var receiver = b
		try receiver.unprotect(bob.provider, message: message)
		#expect(throws: MLS.GroupError.generationAlreadyConsumed(generation: 0)) {
			try receiver.unprotect(bob.provider, message: message)
		}
	}

	@Test("an application message that fails to open leaves the group unchanged")
	func refusedMessagesLeaveGroupUnchanged() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		var sender = a
		var receiver = b
		func message(_ text: String) throws -> MLS.PrivateMessage {
			try sender.protect(
				alice.provider, applicationData: Data(text.utf8), sign: alice.sign)
		}
		let zero = try message("0")
		let one = try message("1")
		let two = try message("2")
		let badlySigned = try Fixture.applicationMessage(
			sender, alice, Data("3".utf8), signature: Data(repeating: 1, count: 64))
		let three = try message("3")

		try receiver.unprotect(bob.provider, message: zero)
		try receiver.unprotect(bob.provider, message: two)
		let before = try receiver.makeSnapshot()

		var corrupted = one
		corrupted.ciphertext[corrupted.ciphertext.count - 1] ^= 0xFF
		#expect {
			try receiver.unprotect(bob.provider, message: corrupted)
		} throws: {
			if case MLS.CryptoError.aeadOpenFailed = $0 { true } else { false }
		}
		#expect(try receiver.makeSnapshot() == before)

		#expect {
			try receiver.unprotect(bob.provider, message: badlySigned)
		} throws: {
			if case MLS.CryptoError.signatureVerificationFailed = $0 {
				true
			} else {
				false
			}
		}
		#expect(try receiver.makeSnapshot() == before)

		#expect(throws: MLS.GroupError.generationAlreadyConsumed(generation: 2)) {
			try receiver.unprotect(bob.provider, message: two)
		}
		#expect(try receiver.makeSnapshot() == before)

		#expect(
			try receiver.unprotect(bob.provider, message: one).applicationData
				== Data("1".utf8))
		#expect(
			try receiver.unprotect(bob.provider, message: three).applicationData
				== Data("3".utf8))
	}

	@Test("a member cannot unprotect its own message")
	func ownMessageRejected() throws {
		let (alice, _, a, _) = try Fixture.pair()
		var sender = a
		let message = try sender.protect(
			alice.provider, applicationData: Data("mine".utf8), sign: alice.sign)
		#expect(throws: MLS.GroupError.cannotDecryptOwnMessage) {
			try sender.unprotect(alice.provider, message: message)
		}
	}

	@Test(
		"a message with a bad framing signature is rejected")
	func badSignatureRejected() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		var receiver = b
		let forged = try Fixture.applicationMessage(
			a, alice, Data("forged".utf8), signature: Data(repeating: 1, count: 64))
		#expect(throws: MLS.CryptoError.self) {
			try receiver.unprotect(bob.provider, message: forged)
		}
	}

	@Test(
		"unprotecting a proposal or commit throws wrongContentType")
	func handshakeContentRejected() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		var receiver = b
		let commit = try Fixture.commit(a, alice, framing: .encrypted)
		guard case .privateMessage(let privateCommit) = commit.message else {
			throw Fixture.Failure("not private")
		}
		#expect(throws: MLS.GroupError.wrongContentType(.commit)) {
			try receiver.unprotect(bob.provider, message: privateCommit)
		}
		#expect(try Fixture.receive(receiver, bob, commit).applied.epoch == 2)
		var sender = a
		let proposal = try Fixture.seal(
			&sender, alice, Data(repeating: 0, count: 8), .proposal)
		#expect(throws: MLS.GroupError.wrongContentType(.proposal)) {
			try receiver.unprotect(bob.provider, message: proposal)
		}
	}

	@Test(
		"a message from a retained previous epoch unprotects")
	func retainedEpochMessage() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		var sender = a
		let old = try sender.protect(
			alice.provider, applicationData: Data("old".utf8), sign: alice.sign)
		let rotated = try Fixture.Signer(alice.signer.suite, identity: "alice-2")
		let provider = alice.provider
		let rotating = try Fixture.commit(
			a, alice,
			newIdentity: MLS.NewSigningIdentity(
				credential: rotated.credential, signatureKey: rotated.publicKey),
			sign: { request in
				try provider.sign(
					privateKey: request.role == .framedContent
						? alice.signer.secretKey : rotated.secretKey,
					content: request.signContent)
			})
		var bobAt2 = try Fixture.receive(b, bob, rotating).applied
		#expect(bobAt2.epoch == 2)
		let received = try bobAt2.unprotect(bob.provider, message: old)
		#expect(received.epoch == 1)
		#expect(received.senderSignatureKey == alice.signer.publicKey)
		#expect(received.applicationData == Data("old".utf8))
	}

	@Test("a wrong signer fails protect and spends nothing; padding lengthens the ciphertext")
	func protectSigningAndPadding() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		var sender = a
		#expect(throws: MLS.CryptoError.self) {
			try sender.protect(
				alice.provider, applicationData: Data("x".utf8), sign: bob.sign)
		}
		let plain = try sender.protect(
			alice.provider, applicationData: Data("x".utf8), sign: alice.sign)
		var receiver = b
		#expect(
			try receiver.unprotect(bob.provider, message: plain).applicationData
				== Data("x".utf8))
		let padded = try sender.protect(
			alice.provider, applicationData: Data("x".utf8), sign: alice.sign,
			paddingLength: 32)
		#expect(padded.ciphertext.count == plain.ciphertext.count + 32)
	}
}
