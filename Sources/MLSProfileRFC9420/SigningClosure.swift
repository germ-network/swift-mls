import MLSCodec
import MLSCrypto
import MLSVocabulary

extension MLS.RFC9420 {
	/// The `signingKey:` sugar's adapter: a stateless key, wrapped as the
	/// trivial closure that ignores `role` and signs with that one key. A
	/// signature-KEY rotation is incoherent under this adapter — the leaf
	/// would declare `NewSigningIdentity.signatureKey` but every role signs
	/// with the same OLD key — so `committing`/`proposeUpdate`'s self-verify
	/// guard is what catches a rotation mistakenly attempted through
	/// `signingKey:` (a credential-only rotation, same key, still works: see
	/// `NewSigningIdentity`).
	public static func signingClosure(
		_ provider: any MLS.CipherSuiteProvider, _ key: MLS.SignatureSecretKey
	) -> SigningClosure {
		{ request in try provider.sign(privateKey: key, content: request.signContent) }
	}

	/// A rotation's signing ring: `.framedContent` stays on `current` (the
	/// enclosing commit/proposal keeps verifying against the sender's
	/// pre-commit leaf); `.leafNode` and `.groupInfo` route to `new` (the
	/// identity `NewSigningIdentity` installs). Library-side so the `switch`
	/// over `SignatureRole` is exhaustive here — a future role added to that
	/// `@nonexhaustive` enum is a compile error in this file, never a silent
	/// fallback to `current`. The ring is for the rotation operation only:
	/// once the commit is affirmed, the app retires it and goes back to the
	/// one-key adapter above with `current := new`.
	public static func signingClosure(
		_ provider: any MLS.CipherSuiteProvider, current: MLS.SignatureSecretKey,
		new: MLS.SignatureSecretKey
	) -> SigningClosure {
		{ request in
			switch request.role {
			case .framedContent:
				try provider.sign(privateKey: current, content: request.signContent)
			case .leafNode, .groupInfo:
				try provider.sign(privateKey: new, content: request.signContent)
			}
		}
	}
}
