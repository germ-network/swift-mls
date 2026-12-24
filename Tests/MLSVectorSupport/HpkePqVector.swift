/// `hpke-pq.json`: `hpkewg/hpke-pq` `test-vectors.json` trimmed to the
/// ML-KEM records this repo checks. See `Vectors/README.md`. hpke-pq records
/// carry no ephemeral key pair or key-schedule intermediates, so this is not
/// `HpkeVector`.
public struct HpkePqVector: Decodable, Sendable {
	public let mode: Int
	public let kemID: UInt16
	public let kdfID: UInt16
	public let aeadID: UInt16
	public let info: HexData
	public let ikmR: HexData
	public let skRm: HexData
	public let pkRm: HexData
	public let enc: HexData
	public let sharedSecret: HexData
	public let suiteID: HexData
	public let key: HexData
	public let baseNonce: HexData
	public let encryptions: [HpkeVector.Encryption]

	enum CodingKeys: String, CodingKey {
		case mode, info, ikmR, skRm, pkRm, enc, key, encryptions
		case kemID = "kem_id"
		case kdfID = "kdf_id"
		case aeadID = "aead_id"
		case sharedSecret = "shared_secret"
		case suiteID = "suite_id"
		case baseNonce = "base_nonce"
	}
}
