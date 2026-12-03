import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import Testing

/// A basic-processing receiver becoming update-capable (-01 §9.5, §10.1).
@Suite struct LateSupplyTests {
	typealias Slim = MLS.Slim

	/// alice's path commit from a pair, with the HPKE keys trimmed from the
	/// carrier bob receives.
	private func trimmedReceiver() throws -> (
		alice: Fixture.Member, bob: Fixture.Member, sent: Fixture.Sent,
		bobAt2: Slim.Group, newLeaf: Slim.HPKEPublicKeyRef
	) {
		let (alice, bob, a, b) = try Fixture.pair()
		let sent = try Fixture.commit(a, alice)
		var trimmed = sent.carrier
		trimmed.hpkePublicKeys = []
		let bobAt2 = try Fixture.receive(b, bob, sent, carrier: trimmed).applied
		let leaf = try #require(try Fixture.draft(of: sent).commit.path).leafNode
		return (alice, bob, sent, bobAt2, leaf.encryptionKeyRef)
	}

	@Test(
		"a receiver given a trimmed carrier processes the commit and reports its missing copath keys"
	)
	func trimmedReceiverProcessesAndLacksKeys() throws {
		let (_, _, sent, bobAt2, newLeaf) = try trimmedReceiver()
		#expect(bobAt2.context == sent.after.context)
		#expect(bobAt2.unresolvedEncryptionKeys == [Slim.ReferenceID(newLeaf)])
	}

	@Test(
		"unresolvedEncryptionKeys lists only keys a path commit from this member would encrypt to"
	)
	func unresolvedEncryptionKeysIsCopathOnly() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(identity: "carol")
		let adding = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier)
		let bobAt2 = try Fixture.receive(b, bob, adding).applied
		let refresh = try Fixture.commit(adding.after, alice)
		var trimmed = refresh.carrier
		trimmed.hpkePublicKeys = []
		let bobAt3 = try Fixture.receive(bobAt2, bob, refresh.message, carrier: trimmed)
			.applied
		let path = try #require(try Fixture.draft(of: refresh).commit.path)
		#expect(path.nodes.count == 2)
		#expect(
			bobAt3.unresolvedEncryptionKeys == [
				Slim.ReferenceID(path.leafNode.encryptionKeyRef)
			])
	}

	@Test(
		"that receiver's path commit throws UnresolvedReferences naming exactly those keys")
	func trimmedReceiverCannotPathCommit() throws {
		let (_, bob, _, bobAt2, newLeaf) = try trimmedReceiver()
		#expect(throws: Slim.UnresolvedReferences(missing: [Slim.ReferenceID(newLeaf)])) {
			try Fixture.commit(bobAt2, bob)
		}
	}

	@Test(
		"after supply the receiver's path commit succeeds and peers process it")
	func supplyMakesReceiverUpdateCapable() throws {
		let (alice, bob, sent, bobAt2, _) = try trimmedReceiver()
		var supplied = bobAt2
		try supplied.supply(sent.carrier, using: bob.provider)
		#expect(supplied.unresolvedEncryptionKeys.isEmpty)
		let reply = try Fixture.commit(supplied, bob)
		let aliceAt3 = try Fixture.receive(sent.after, alice, reply).applied
		#expect(aliceAt3.context == reply.after.context)
	}

	@Test(
		"supply ignores keys the current tree does not reference")
	func supplyIgnoresUnreferencedKeys() throws {
		let (_, bob, _, bobAt2, newLeaf) = try trimmedReceiver()
		let stranger = try Fixture.member(identity: "stranger")
		let invalid = MLS.HpkePublicKey(Data(repeating: 4, count: 5))
		var supplied = bobAt2
		try supplied.supply(
			Slim.LargeObjectCarrier(
				hpkePublicKeys: stranger.carrier.hpkePublicKeys + [invalid]),
			using: bob.provider)
		#expect(supplied.unresolvedEncryptionKeys == [Slim.ReferenceID(newLeaf)])
		#expect(
			supplied.treeObjects().hpkePublicKeys.count
				== bobAt2.treeObjects().hpkePublicKeys.count)
	}

	@Test(
		"supply rejects a key that fails HPKE public key validation")
	func supplyRejectsInvalidKey() throws {
		let suite = MLS.CipherSuite(id: 0x0007)
		let alice = try Fixture.member(suite)
		let signer = try Fixture.Signer(suite, identity: "bad")
		let provider = signer.provider
		let invalid = MLS.HpkePublicKey(Data(repeating: 4, count: 97))
		let (_, initKey) = try provider.hpkeGenerateKeyPair()
		let batch = try Slim.KeyPackage.makeBatch(
			[
				Slim.KeyPackage.BatchEntry(
					initKey: initKey, encryptionKey: invalid,
					lifetime: MLS.Lifetime(notBefore: 0, notAfter: .max),
					capabilities: Fixture.slimCapabilities(suite))
			], signatureKey: signer.publicKey, credential: signer.credential,
			sign: signer.signingClosure, using: provider)
		let ref = try Slim.HPKEPublicKeyRef.compute(for: invalid, using: alice.provider)
		#expect(ref == batch.keyPackages[0].leafNode.encryptionKeyRef)
		let good = try Fixture.member(suite, identity: "good")
		let goodKey = try #require(
			good.carrier.hpkePublicKeys.first {
				(try? Slim.HPKEPublicKeyRef.compute(for: $0, using: alice.provider))
					== good.keyPackage.leafNode.encryptionKeyRef
			})
		let goodInitKey = try #require(
			good.carrier.hpkePublicKeys.first {
				(try? Slim.HPKEPublicKeyRef.compute(for: $0, using: alice.provider))
					== good.keyPackage.outerKeyPackage.initKeyRef
			})
		let sent = try Fixture.commit(
			try alice.create(), alice,
			proposals: [
				.proposal(.add(batch.keyPackages[0])), Fixture.add(good),
			],
			carrier: Slim.LargeObjectCarrier(
				hpkePublicKeys: [initKey, goodInitKey],
				signaturePublicKeys: batch.carrier.signaturePublicKeys
					+ good.carrier.signaturePublicKeys,
				credentials: batch.carrier.credentials + good.carrier.credentials,
				signatures: batch.carrier.signatures + good.carrier.signatures),
			path: false)
		let missing = sent.after.unresolvedEncryptionKeys
		#expect(missing.count == 2)

		var group = sent.after
		let before = group.treeObjects().hpkePublicKeys.count
		#expect(throws: MLS.CryptoError.self) {
			try group.supply(
				Slim.LargeObjectCarrier(hpkePublicKeys: [goodKey, invalid]),
				using: alice.provider)
		}
		#expect(group.treeObjects().hpkePublicKeys.count == before)
		#expect(group.unresolvedEncryptionKeys == missing)
	}

	@Test(
		"keys for slots no longer in the tree leave the store when an epoch applies")
	func keyStorePrunedOnEpochAdvance() throws {
		let (alice, bob, a, b) = try Fixture.pair()
		let carol = try Fixture.member(identity: "carol")
		let adding = try Fixture.commit(
			a, alice, proposals: [Fixture.add(carol)], carrier: carol.carrier)
		let bobAt2 = try Fixture.receive(b, bob, adding).applied
		func refs(_ group: Slim.Group) throws -> Set<Slim.HPKEPublicKeyRef> {
			Set(
				try group.treeObjects().hpkePublicKeys.map {
					try Slim.HPKEPublicKeyRef.compute(
						for: $0, using: alice.provider)
				})
		}
		let carolKey = carol.keyPackage.leafNode.encryptionKeyRef
		#expect(try refs(bobAt2).contains(carolKey))

		let removing = try Fixture.commit(
			adding.after, alice,
			proposals: [.proposal(.remove(MLS.LeafIndex(value: 2)))])
		let bobAt3 = try Fixture.receive(bobAt2, bob, removing).applied
		#expect(try !refs(removing.after).contains(carolKey))
		#expect(try !refs(bobAt3).contains(carolKey))
	}
}
