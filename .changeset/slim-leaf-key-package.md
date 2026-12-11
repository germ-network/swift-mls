---
"@germ-network/swift-mls": minor
---

`MLS.Slim` (pinned to draft-robert-mls-slim-01, no library product yet) gains the §5.1 and §7 wire structures, `LeafNode`, `LeafNodeTBS`, `KeyPackageMerkleProof`, `OuterKeyPackage`, `KeyPackageBatchTBS`, `KeyPackage`, `KeyPackageRef` and `OuterKeyPackageHash`, plus the §7.1 KeyPackage-batch Merkle tree. Slim ratchet trees hash over slim encodings with `HPKEPublicKeyRef` node slots. `HashWithLabel` and the OuterKeyPackageHash component id (0x8001) are working interpretations, in `MLS.Slim.Draft01`.
