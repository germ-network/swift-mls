---
"@germ-network/swift-mls": minor
---

**Breaking:** Removed `MLS.RFC9420.MessageKeySource`, along with the functions that consumed it: `sealPrivate`, both `protectPrivate` overloads and `unprotectPrivate`. `openSenderData` and `openPrivateContent`, which only `unprotectPrivate` combined, are removed too. Use `Group.protect` and `Group.unprotect` for application messages, and the group's own proposal and commit APIs for handshake messages. These track ratchet generations, delete consumed keys and refuse messages from the caller's own leaf, which a `MessageKeySource` conformer had to get right by itself.

**Breaking:** Removed `MLS.FramingError.privateMessageRequiresMemberSender`. Only `sealPrivate` threw it.
