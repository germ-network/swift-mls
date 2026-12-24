---
"@germ-network/swift-mls": patch
---

The package manifest no longer pins swift-certificates; a released version now resolves transitively. We had previously pinned a revision that supported swift-crypto 5. The manifest also declares Swift tools version 6.2.3, which had already been required.

The library products and their sources are unchanged.
