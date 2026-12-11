---
"@germ-network/swift-mls": minor
---

`MLS.Slim` commits that carry a path and keep the sender's signature key omit the framing signature, as -01 §9.2 and §9.4 specify: the path leaf's `OuterUpdateHash` component binds the commit, and a commit that rotates the key keeps its framing signature. A received commit is rejected if the signature is present or absent contrary to that rule. To let the leaf be signed over the path ciphertexts, the path-secret HPKE context hashes the committer's leaf as blank, this package's experimental choice and a departure from RFC 9420 §7.6 and §12.4.1; `MLS.RFC9420` is unchanged. `MLS.Slim` is now **experimental** in `spec/README.md`, the wire size of its commits and Welcomes changes, and the slim-01 vectors and benchmark rows are regenerated.
