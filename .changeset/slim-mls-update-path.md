---
"@germ-network/swift-mls": patch
---

`MLS.Slim` now rejects a commit that carries an Update proposal, or a path leaf, whose capabilities omit `slim_mls`, as it already did for Adds, and `spec/README.md` states the wider rule. The `Draft01.RecipientIdentifierType` code-point namespace is renamed `Draft01.RecipientType`; the wire struct `MLS.Slim.RecipientIdentifierType` keeps its name.
