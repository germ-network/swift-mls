---
"@germ-network/swift-mls": minor
---

**Breaking:** removes the `MLSSecretTree` library product,
and demotes `MLS.SecretTree` from `public` to `package`.
The product offered no usable API: that empty enum was its only public declaration.

If your manifest depends on `MLSSecretTree`, delete that dependency.
