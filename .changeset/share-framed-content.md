---
"@germ-network/swift-mls": minor
---

`MLS.RFC9420.Content` and `MLS.RFC9420.FramedContent` are now typealiases for generic types that `MLS.Slim` (unreleased) also uses. Their names, cases, members and wire encoding are unchanged. **Breaking** only if your target enables Swift's `MemberImportVisibility`: add `import MLSVocabulary` to files that use their cases, members or initializers. That module has no library product, but it can be imported by any target that depends on `MLSProfileRFC9420`.
