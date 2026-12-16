import Foundation

/// SHAKE256 (FIPS 202), the XOF draft-ietf-hpke-pq-05 §3 uses for ML-KEM
/// `DeriveKeyPair`. Neither CryptoKit nor swift-crypto exposes SHAKE, so this
/// is a minimal Keccak-f[1600] sponge. Not constant-time with respect to the
/// message length, which is public here.
func shake256(_ message: Data, outputByteCount: Int) -> Data {
	preconditionFailure("not yet implemented")
}
