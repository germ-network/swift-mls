import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import Testing

@Suite("LargeObjectResolver (draft-robert-mls-slim-01 §6, §15)")
struct LargeObjectResolverTests {
	typealias Slim = MLS.Slim

	static let key = MLS.HpkePublicKey(Data(repeating: 0x42, count: 32))

	@Test(
		"a carried object resolves by its recomputed ref", .pending,
		arguments: Fixture.suites)
	func resolvesFromCarrier(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		var resolver = Slim.LargeObjectResolver()
		try resolver.add(
			Slim.LargeObjectCarrier(hpkePublicKeys: [Self.key]), using: provider)
		let ref = try Slim.HPKEPublicKeyRef.compute(for: Self.key, using: provider)
		#expect(resolver.resolve(ref, using: provider) == .resolved(Self.key))
	}

	@Test("every carrier field is indexed", .pending)
	func indexesEveryField() throws {
		let provider = try Fixture.provider(.init(id: 0x0001))
		let credential = MLS.Credential.basic(identity: Data([1]))
		let signatureKey = MLS.SignaturePublicKey(Data([2]))
		let ciphertext = MLS.HpkeCiphertext(kemOutput: Data([3]), ciphertext: Data([4]))
		let signature = Slim.Signature(Data([5]))
		var resolver = Slim.LargeObjectResolver()
		try resolver.add(
			Slim.LargeObjectCarrier(
				signaturePublicKeys: [signatureKey], credentials: [credential],
				hpkeCiphertexts: [ciphertext], signatures: [signature]),
			using: provider)
		#expect(
			resolver.resolve(
				try .compute(for: credential, using: provider), using: provider)
				== .resolved(credential))
		#expect(
			resolver.resolve(
				try .compute(for: signatureKey, using: provider), using: provider)
				== .resolved(signatureKey))
		#expect(
			resolver.resolve(
				try .compute(for: ciphertext, using: provider), using: provider)
				== .resolved(ciphertext))
		#expect(
			resolver.resolve(
				try .compute(for: signature, using: provider), using: provider)
				== .resolved(signature))
	}

	/// -01 §6 step 3: unresolved is not a verdict on the message; the caller
	/// may fetch the object and retry.
	@Test("unresolved, then resolved once the object is added", .pending)
	func holdAndRetry() throws {
		let provider = try Fixture.provider(.init(id: 0x0001))
		var resolver = Slim.LargeObjectResolver()
		let ref = try Slim.HPKEPublicKeyRef.compute(for: Self.key, using: provider)
		#expect(resolver.resolve(ref, using: provider) == .unresolved)
		try resolver.add(Self.key, using: provider)
		#expect(resolver.resolve(ref, using: provider) == .resolved(Self.key))
	}

	/// -01 §15: "MUST ignore objects whose hash does not match".
	@Test("a candidate that doesn't match leaves the ref unresolved", .pending)
	func ignoresMismatch() throws {
		let provider = try Fixture.provider(.init(id: 0x0001))
		var resolver = Slim.LargeObjectResolver()
		try resolver.add(MLS.HpkePublicKey(Data([0x01])), using: provider)
		let ref = try Slim.HPKEPublicKeyRef.compute(for: Self.key, using: provider)
		#expect(resolver.resolve(ref, using: provider) == .unresolved)
	}

	/// The same bytes as a different object kind hash under a different label,
	/// so they never satisfy the other kind's ref.
	@Test("kinds don't cross: identical bytes under another kind stay unresolved", .pending)
	func kindsAreSeparate() throws {
		let provider = try Fixture.provider(.init(id: 0x0001))
		var resolver = Slim.LargeObjectResolver()
		try resolver.add(MLS.SignaturePublicKey(Self.key.data), using: provider)
		let ref = try Slim.HPKEPublicKeyRef.compute(for: Self.key, using: provider)
		#expect(resolver.resolve(ref, using: provider) == .unresolved)
	}

	/// -01 §15: the cache key includes the hash function. Entries are keyed by
	/// suite, so suites 0x0001 and 0x0002 (both SHA-256) don't share either.
	@Test("an object added under one suite doesn't resolve under another", .pending)
	func suitesAreSeparate() throws {
		let suite1 = try Fixture.provider(.init(id: 0x0001))
		let suite2 = try Fixture.provider(.init(id: 0x0002))
		var resolver = Slim.LargeObjectResolver()
		try resolver.add(Self.key, using: suite1)
		let ref = try Slim.HPKEPublicKeyRef.compute(for: Self.key, using: suite2)
		#expect(ref == (try Slim.HPKEPublicKeyRef.compute(for: Self.key, using: suite1)))
		#expect(resolver.resolve(ref, using: suite2) == .unresolved)
	}

	@Test(
		"a ref that isn't Nh bytes is invalid, not unresolved", .pending,
		arguments: Fixture.suites)
	func wrongLengthIsInvalid(suite: MLS.CipherSuite) throws {
		let provider = try Fixture.provider(suite)
		let resolver = Slim.LargeObjectResolver()
		let ref = Slim.HPKEPublicKeyRef(Data(repeating: 0, count: provider.hashSize - 1))
		#expect(
			resolver.resolve(ref, using: provider)
				== .invalid(
					.lengthMismatch(
						expected: provider.hashSize,
						actual: provider.hashSize - 1)))
	}
}
