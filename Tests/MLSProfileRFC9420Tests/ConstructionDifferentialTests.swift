import Foundation
import MLSCodec
import MLSCrypto
import MLSFraming
import SecretBytes
import Testing

@testable import MLSProfileRFC9420

/// The engine-built commit against the previous in-profile construction.
/// Both runs share one provider that memoises `hpkeSeal` by its inputs and
/// one signer that memoises by (role, content), with the same
/// `CommitRandomness` and `reuseGuard`. The second run replays the first's
/// ciphertexts and signatures, so any change in what is sealed or signed,
/// or in what order, shows as a byte difference.
@Suite struct ConstructionDifferentialTests {
	enum Case: CaseIterable {
		case pathCommit
		case pathlessCommit
		case addWithWelcome
		case credentialRotation
		case siblingMemberships
	}

	/// Forwards to `inner`, but a repeated `hpkeSeal` returns the first
	/// result.
	final class MemoProvider: MLS.CipherSuiteProvider, @unchecked Sendable {
		let inner: any MLS.CipherSuiteProvider
		private var seals: [Data: (enc: Data, ciphertext: Data)] = [:]

		init(_ inner: any MLS.CipherSuiteProvider) { self.inner = inner }

		var cipherSuite: MLS.CipherSuite { inner.cipherSuite }
		var hashSize: Int { inner.hashSize }
		var aeadKeySize: Int { inner.aeadKeySize }
		var aeadNonceSize: Int { inner.aeadNonceSize }
		var hpkeSecretKeySize: Int? { inner.hpkeSecretKeySize }

		func randomBytes(_ count: Int) -> Data { inner.randomBytes(count) }
		func hash(_ data: Data) throws -> Data { try inner.hash(data) }
		func kdfExtract(salt: some ContiguousBytes, ikm: some ContiguousBytes) throws
			-> Data
		{
			try inner.kdfExtract(salt: salt, ikm: ikm)
		}
		func kdfExpand(prk: some ContiguousBytes, info: Data, length: Int) throws -> Data {
			try inner.kdfExpand(prk: prk, info: info, length: length)
		}
		func kdfExtractSecret(salt: some ContiguousBytes, ikm: some ContiguousBytes) throws
			-> SecretBytes
		{
			try inner.kdfExtractSecret(salt: salt, ikm: ikm)
		}
		func kdfExpandSecret(
			prk: some ContiguousBytes, info: Data, length: Int
		) throws -> SecretBytes {
			try inner.kdfExpandSecret(prk: prk, info: info, length: length)
		}
		func sign(privateKey: MLS.SignatureSecretKey, content: Data) throws -> Data {
			try inner.sign(privateKey: privateKey, content: content)
		}
		func verify(
			publicKey: MLS.SignaturePublicKey, content: Data, signature: Data
		) throws -> Bool {
			try inner.verify(
				publicKey: publicKey, content: content, signature: signature)
		}
		func aeadSeal(key: Data, nonce: Data, aad: Data?, plaintext: Data) throws -> Data {
			try inner.aeadSeal(key: key, nonce: nonce, aad: aad, plaintext: plaintext)
		}
		func aeadOpen(key: Data, nonce: Data, aad: Data?, ciphertext: Data) throws -> Data {
			try inner.aeadOpen(key: key, nonce: nonce, aad: aad, ciphertext: ciphertext)
		}
		func hpkeGenerateKeyPair() throws -> (MLS.HpkeSecretKey, MLS.HpkePublicKey) {
			try inner.hpkeGenerateKeyPair()
		}
		func hpkeSeal(
			publicKey: MLS.HpkePublicKey, info: Data, aad: Data?, plaintext: Data
		) throws -> (enc: Data, ciphertext: Data) {
			var memoKey = publicKey.data
			memoKey.append(info)
			memoKey.append(aad ?? Data())
			memoKey.append(plaintext)
			memoKey.append(Data([aad == nil ? 0 : 1]))
			let digest = try inner.hash(memoKey)
			if let hit = seals[digest] { return hit }
			let sealed = try inner.hpkeSeal(
				publicKey: publicKey, info: info, aad: aad, plaintext: plaintext)
			seals[digest] = sealed
			return sealed
		}
		func hpkeOpen(
			enc: Data, secretKey: MLS.HpkeSecretKey, info: Data, aad: Data?,
			ciphertext: Data
		) throws -> Data {
			try inner.hpkeOpen(
				enc: enc, secretKey: secretKey, info: info, aad: aad,
				ciphertext: ciphertext)
		}
		func hpkeDeriveKeyPair(
			ikm: some ContiguousBytes
		) throws -> (MLS.HpkeSecretKey, MLS.HpkePublicKey) {
			try inner.hpkeDeriveKeyPair(ikm: ikm)
		}
		func validateHpkePublicKey(_ key: MLS.HpkePublicKey) throws {
			try inner.validateHpkePublicKey(key)
		}
	}

	/// Answers each (role, content) once with `base`'s signature and replays
	/// it afterwards, logging every request in order.
	final class MemoSigner: @unchecked Sendable {
		let base: MLS.RFC9420.SigningClosure
		private var memo: [Data: Data] = [:]
		private(set) var requests: [[UInt8]] = []

		init(_ base: @escaping MLS.RFC9420.SigningClosure) { self.base = base }

		func resetLog() { requests = [] }

		var closure: MLS.RFC9420.SigningClosure {
			{ [self] request in
				var key = Data([roleTag(request.role)])
				key.append(request.signContent)
				requests.append(Array(key))
				if let hit = memo[key] { return hit }
				let signature = try base(request)
				memo[key] = signature
				return signature
			}
		}

		private func roleTag(_ role: MLS.SignatureRole) -> UInt8 {
			switch role {
			case .leafNode: 1
			case .framedContent: 2
			case .groupInfo: 3
			}
		}
	}

	private static let provider = SelfInteropTests.provider

	/// The sealed message, Welcome, new context and ordered (role, content)
	/// signing requests are byte-equal across the two constructions, under
	/// both handshake framings.
	@Test(arguments: Case.allCases, [false, true])
	func engineConstructionMatchesProfileConstruction(
		_ scenario: Case, publicFraming: Bool
	) throws {
		let fixture = try PerMembershipSendTests.multi()
		let carol = try SelfInteropTests.member("carol")
		let memo = MemoProvider(Self.provider)
		let rotated = try CredentialRotationAuthoringTests.rotatedIdentity("alice-rotated")
		let signer = MemoSigner(
			scenario == .credentialRotation
				? MLS.RFC9420.signingClosure(
					Self.provider, current: fixture.alice.signingKey,
					new: rotated.signingKey)
				: MLS.RFC9420.signingClosure(
					Self.provider, fixture.alice.signingKey))
		let randomness = try MLS.RFC9420.Group.CommitRandomness.generate(Self.provider)
		let guardBytes = MLS.Framing.ReuseGuard(Data([1, 2, 3, 4]))

		let pskID = MLS.RFC9420.PreSharedKeyIdentifier.external(
			pskID: Data("shared".utf8),
			nonce: Data(repeating: 7, count: Self.provider.hashSize))
		var group = fixture.aliceView
		var proposals: [MLS.RFC9420.ProposalOrRef] = []
		var includePath = true
		var identity: MLS.RFC9420.NewSigningIdentity?
		switch scenario {
		case .pathCommit: break
		case .pathlessCommit:
			proposals = [.proposal(.add(carol.keyPackage))]
			includePath = false
		case .addWithWelcome:
			proposals = [
				.proposal(.add(carol.keyPackage)), .proposal(.preSharedKey(pskID)),
			]
		case .credentialRotation: identity = rotated.identity
		case .siblingMemberships: group = fixture.multi
		}
		let committerIndex = 0
		let pskResolver: (MLS.RFC9420.PreSharedKeyIdentifier) throws -> SecretBytes? = {
			_ in
			try SecretBytes(bytes: Data(repeating: 9, count: Self.provider.hashSize))
		}

		func run(
			_ construct: (MLS.RFC9420.Group) throws ->
				MLS.RFC9420.Transition<
					MLS.RFC9420.SentCommit
				>
		) throws -> (
			message: Data, welcome: Data?, context: Data, requests: [[UInt8]],
			keys: [MLS.LeafIndex: [UInt32: Data]], effects: MLS.RFC9420.CommitEffects,
			resumption: Data, generations: [UInt32], removed: Set<MLS.LeafIndex>
		) {
			signer.resetLog()
			let transition = try construct(group)
			let generations = transition.group.memberships.map {
				$0.ownSend.nextGeneration(isHandshake: true)
			}
			let sent = transition.takeOutput()
			let result = (
				message: try sent.message.mlsEncoded(),
				welcome: try sent.welcome?.mlsEncoded(),
				context: try sent.pending.newContext.mlsEncoded(),
				requests: signer.requests,
				keys: sent.pending.delta.newSecretKeysByLeaf.mapValues {
					$0.mapValues { $0.data.withUnsafeBytes { Data($0) } }
				},
				effects: sent.pending.effects,
				resumption: sent.pending.delta.newResumptionPsk.withUnsafeBytes {
					Data($0)
				},
				generations: generations,
				removed: sent.pending.removedMemberships
			)
			_ = sent.takePending()
			return result
		}

		let legacy = try run {
			try $0.legacyCommitting(
				committerIndex: committerIndex, memo, proposals: proposals,
				sign: signer.closure, randomness: randomness,
				lifetimeCheck: .unchecked,
				includePath: includePath,
				framing: publicFraming ? .publicMessage : .privateMessage,
				reuseGuard: guardBytes, psk: pskResolver, newIdentity: identity)
		}
		let engine = try run {
			try $0.committing(
				committerIndex: committerIndex, memo, proposals: proposals,
				sign: signer.closure, randomness: randomness,
				lifetimeCheck: .unchecked,
				includePath: includePath,
				framing: publicFraming ? .publicMessage : .privateMessage,
				reuseGuard: guardBytes, psk: pskResolver, newIdentity: identity)
		}
		#expect(engine.message == legacy.message)
		#expect(engine.welcome == legacy.welcome)
		#expect(engine.context == legacy.context)
		#expect(engine.requests == legacy.requests)
		#expect(engine.keys == legacy.keys)
		#expect(engine.effects == legacy.effects)
		#expect(engine.resumption == legacy.resumption)
		#expect(engine.generations == legacy.generations)
		#expect(engine.removed == legacy.removed)
		#expect(
			(engine.welcome != nil)
				== (scenario == .pathlessCommit || scenario == .addWithWelcome))
	}
}
