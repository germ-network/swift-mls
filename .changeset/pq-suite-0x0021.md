---
"@germ-network/swift-mls": minor
---

`SwiftCryptoProvider` offers the provisional suite `MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65` (`.mlkem768Aes256Mldsa65`, 0x0021, draft-ietf-mls-pq-ciphersuites-08) where ML-KEM and ML-DSA are available. Its HPKE secret keys are stored as 96 bytes (the 64-byte ML-KEM seed followed by SHA3-256 of the encapsulation key), so `hpkeSecretKeySize` is 96. Adds the public `hpkeBaseModeKeySchedule(suiteID:sharedSecret:info:)` to the HPKE provider toolkit. The codepoint may change before the draft is published.
