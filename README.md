# swift-mls

A construction kit for [MLS](https://datatracker.ietf.org/doc/rfc9420/)-family protocols in Swift, built on [swift-crypto](https://github.com/apple/swift-crypto).

MLS is specified as one protocol, but contains a complex composition of
multiple components - principally, a ratchet tree, an epoch key schedule,
and a family of wire formats. This repository provides building blocks of
each component, to simplify implementing the many extensions to MLS.

RFC 9420 is implemented here as one **profile** built on these components,
instead of a base with layered-on modifications.

## Motivation

There are mature implementations of MLS already in peer languages to Swift —
why this one?

First, to enable full access to MLS capabilities for a Swift adopter without
the flattening of API expressiveness through an FFI layer.

There are two additional goals that come out of our experience with shipping
MLS.

**Reusable Components**

The [MLS WG](https://datatracker.ietf.org/wg/mls/about/) continues to produce new drafts and extensions
as adoption continues and features grow.
We've found it cumbersome to implement behaviors that diverge from RFC
9420 either inline, or as a permanently maintained fork.

Motivated by our work with
[oauth4swift](https://github.com/germ-network/oauth4swift), we want to explore
modular code reuse for many profiles. That library, in the pattern of the
mature [oauth4web](https://github.com/panva/oauth4webapi), exposes reusable
building blocks from which adopters can construct particular varieties of
OAuth clients. Similarly, we want to extract the modular building blocks of
MLS, so that we can more easily, expressively, and clearly define draft
behavior (or combinatorics of draft behavior[^combinatorics]) without
impacting the core RFC 9420 implementation.

**Functional and Value Interfaces**

We've preferred handling persistence outside of the MLS state machine.
Rather than injecting persistence into the session and client objects,
we opt to express the API so that the caller can handle side effects
like mutation of the MLS state machine.

This allows the caller to atomically persist state changes inside and
outside the MLS state machine, e.g. as one operation:

* consumption of the ciphertext
* consumption of the decryption key in the secret tree
* persistence of the decrypted message and its effects

Indeed, this seems expensive to pass groups as value objects! We rely
on Swift's [copy on write](https://github.com/swiftlang/swift/blob/main/docs/OptimizationTips.rst#advice-use-copy-on-write-semantics-for-large-values) mechanics to optimize this.

## Component Modules

| Components | Scope | Specification | Depends on |
|---|---|---|---|
| `MLSExtensions` | Exporter tree, component IDs, application PSKs | draft-ietf-mls-extensions | `MLSSecretTree`, `MLSTreeMath`, `MLSCrypto`, `MLSCodec` |
| `MLSTreeKEM` | Ratchet tree, update paths, tree and parent hashes | RFC 9420 §7 | `MLSTreeMath`, `MLSCrypto`, `MLSCodec` |
| `MLSKeySchedule` | Epoch secrets, PSK mixing, message key ratchets | RFC 9420 §8–9 | `MLSCrypto`, `MLSCodec` |
| `MLSSecretTree` | Secret tree that deletes secrets as they're used | RFC 9420 §9 | `MLSTreeMath`, `MLSCrypto`, `MLSCodec` |
| `MLSFraming` | Message framing, transcript hashes, membership and confirmation tags | RFC 9420 §6, §8.2 | `MLSTreeMath`, `MLSCrypto`, `MLSCodec` |
| `MLSTreeMath` | Array-based tree indexing | RFC 9420 Appendix C | `MLSCodec` |
| `MLSCrypto` | Cipher suites, HPKE, labeled operations | RFC 9420 §5 | `MLSCodec` |
| `MLSCodec` | TLS-style encoding and decoding | RFC 9420 §2.1 | — |

## Status

| Module | Scope | Specification | Status |
|---|---|---|---|
| `MLSProfileRFC9420` | `MLS.RFC9420`, the base MLS protocol | RFC 9420 | **conformant** for the core group lifecycle |
| `MLSProfileSlim` | `MLS.Slim`, MLS with large objects replaced by references | draft-robert-mls-slim-01 | **tracking**, one declared deviation — no wire or state stability across draft revisions; see [`spec/README.md`](spec/README.md) |
| `MLSCombiner` | Pairs a classical and a post-quantum RFC 9420 group | draft-ietf-mls-combiner-02 | **deprecated**, not recommended for new use |

```mermaid
flowchart TD
    Combiner[MLSCombiner]

    subgraph Profiles
        RFC[MLSProfileRFC9420]
        Slim[MLSProfileSlim]
    end

    Engine([MLSGroupEngine])
    Vocab([MLSVocabulary])
    SecretTree([MLSSecretTree])
    Framing[MLSFraming]
    TreeKEM[MLSTreeKEM]
    Extensions[MLSExtensions]
    KeySchedule[MLSKeySchedule]
    Crypto[MLSCrypto]
    TreeMath[MLSTreeMath]
    Codec[MLSCodec]

    Combiner --> RFC
    RFC --> Engine
    Slim --> Engine
    Engine --> Vocab
    Engine --> TreeKEM
    Vocab --> Framing
    Vocab --> Extensions
    Vocab --> KeySchedule
    Extensions --> SecretTree
    Framing --> Crypto
    Framing --> TreeMath
    TreeKEM --> Crypto
    TreeKEM --> TreeMath
    SecretTree --> Crypto
    SecretTree --> TreeMath
    KeySchedule --> Crypto
    Crypto --> Codec
    TreeMath --> Codec
```

`MLS.RFC9420` implements the core group lifecycle, but does not yet implement
ReInit, Subgroup Branching, External Joins and Commits, or External Senders.

`MLS.RFC9420` is verified against the official RFC 9420 test vectors and runs
against mls-rs under the mlswg interop harness, agreeing in both directions on
every feature both stacks implement.
See [`spec/conformance.md`](spec/conformance.md) for the per-vector accounting.

As of December 2026, we favor pure PQ cipher suites, so `MLSCombiner` is no longer
recommended for new adoption.

## Out of scope

This library does not incorporate the Authentication Service's judgement
within its own operations. The MLS architecture document describes
the AS as an abstract layer. Rather than injecting it into our objects,
we defer to the caller to interface with that layer.

For example, processing a commit is a two-step operation. This package
exposes an API that validates MLS rules and returns a pending value that
reports on the proposed effects of the commit.
The application should then validate
those effects with its AS, before applying those effects in a second step.

The first step has a small side-effect, in that a commit transmitted in
a PrivateMessage will correctly consume a key from the sender's handshake ratchet
on decryption.

However, the significant epochal change is deferred until the caller can validate
the effects against the AS.

## Licence

MIT. See [LICENSE](LICENSE).

[^combinatorics]: Rohan Mahy, "Rohan's Draft," IETF 124 MLS working group, slide 22: <https://datatracker.ietf.org/meeting/124/materials/slides-124-mls-rohans-draft-00>
