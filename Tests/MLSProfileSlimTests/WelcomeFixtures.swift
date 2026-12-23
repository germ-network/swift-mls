import Foundation
import MLSCodec
import MLSCrypto
import MLSKeySchedule
import MLSProfileSlim
import MLSVocabulary
import SecretBytes
import Testing

/// Reading a SlimWelcome the way a recipient does, for tests that inspect
/// what a commit emitted.
extension Fixture {
	/// The TLS encoding of `info` in `envelope`.
	static func encoded(_ info: Slim.GroupInfo, in envelope: Slim.Envelope) throws -> Data {
		var writer = MLS.Writer()
		try info.encode(in: envelope, to: &writer)
		return writer.data
	}

	/// The GroupInfo `welcome` carries in the clear, or opened with
	/// `welcomeSecret` when it is encrypted.
	static func groupInfo(
		of welcome: Slim.Welcome, welcomeSecret: SecretBytes,
		provider: any MLS.CipherSuiteProvider
	) throws -> Slim.GroupInfo {
		switch try #require(welcome.groupInfo) {
		case .plaintext(let info): return info
		case .encrypted(let sealed):
			let (key, nonce) = try MLS.KeySchedule.welcomeKeyNonce(
				provider, welcomeSecret: welcomeSecret)
			var reader = MLS.Reader(
				try provider.aeadOpen(
					key: key, nonce: nonce, aad: nil, ciphertext: sealed))
			let info = try Slim.GroupInfo.decode(in: .encrypted, from: &reader)
			try reader.finish()
			return info
		}
	}

	/// The HPKE context `welcome`'s entries are encrypted under (-01 §8.3);
	/// `info` is the clear GroupInfo when it is not in the Welcome.
	static func entryContext(of welcome: Slim.Welcome, info: Slim.GroupInfo?) throws -> Data {
		switch welcome.groupInfo {
		case .encrypted(let sealed): return sealed
		case .plaintext(let info): return try encoded(info, in: .clear)
		case nil: return try encoded(try #require(info), in: .clear)
		}
	}

	/// `entry` opened with `key` under `context`.
	static func groupSecrets(
		_ entry: Slim.EncryptedGroupSecrets, context: Data, key: MLS.HpkeSecretKey,
		provider: any MLS.CipherSuiteProvider
	) throws -> MLS.GroupSecrets {
		try MLS.GroupSecrets(
			mlsEncoded: MLS.decryptWithLabel(
				provider, privateKey: key, label: "Welcome", context: context,
				enc: entry.encryptedGroupSecrets.kemOutput,
				ciphertext: entry.encryptedGroupSecrets.ciphertext))
	}

	/// `sent`'s Welcome with its GroupInfo populated by the DS when the sender
	/// omitted it.
	static func delivered(_ sent: Sent) throws -> Slim.Welcome {
		let welcome = try #require(sent.sentWelcome)
		var message = welcome.message
		if let info = welcome.groupInfo { message.groupInfo = .plaintext(info) }
		return message
	}

	/// The objects a DS delivers beside `sent`'s Welcome: its carrier and the
	/// committer's tree objects.
	static func deliveredCarrier(_ sent: Sent) throws -> Slim.LargeObjectCarrier {
		var carrier = try #require(sent.sentWelcome).carrier
		carrier.merge(sent.after.treeObjects())
		return carrier
	}

	/// `joiner` joining from the SlimWelcome `sent` emitted.
	static func joinWelcome(
		_ joiner: Member, _ sent: Sent, welcome: Slim.Welcome? = nil,
		carrier: Slim.LargeObjectCarrier? = nil,
		psk: (MLS.PreSharedKeyIdentifier) throws -> SecretBytes? = { _ in nil }
	) throws -> Slim.Group {
		try Slim.Group.joining(
			joiner.provider, welcome: try welcome ?? delivered(sent),
			carrier: try carrier ?? deliveredCarrier(sent),
			keyPackage: joiner.keyPackage,
			initSecretKey: joiner.initSecretKey, leafSecretKey: joiner.leafSecretKey,
			psk: psk)
	}
}

extension MLS.Slim.LargeObjectCarrier {
	fileprivate mutating func merge(_ other: Self) {
		hpkePublicKeys += other.hpkePublicKeys
		signaturePublicKeys += other.signaturePublicKeys
		credentials += other.credentials
		hpkeCiphertexts += other.hpkeCiphertexts
		signatures += other.signatures
	}
}
