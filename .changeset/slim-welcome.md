---
"@germ-network/swift-mls": minor
---

`MLS.Slim.Group.committing` emits a SlimWelcome for the members a commit adds (`SentCommit.welcome`), presented per `WelcomePresentation`: an encrypted GroupInfo, a plaintext one, or none for the Delivery Service to populate (-01 §8.1–§8.3), with `slim_key_package_ref` or `leaf_node_index` recipients (a leaf-index entry is encrypted to the leaf's HPKE key, this package's reading, not the draft's). A commit with Adds now needs each recipient's init key (or leaf key) resolvable. `MLS.Slim.Group.joining` joins from a SlimWelcome: it verifies the GroupInfo signature before any other check, accepts trees missing HPKE keys (basic processing), throws one `UnresolvedReferences` naming every missing object, and rejects a Welcome without `group_info` (`WireRuleError.groupInfoAbsent`).
