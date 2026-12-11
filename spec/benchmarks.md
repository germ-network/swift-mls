# Wire-size and signature-count baseline

The numbers the draft profiles measure against, established at phase 6.
`BaselineBenchmarkTests` asserts every figure in the **Baseline** table
exactly, so that table and the code cannot drift apart silently; the
target rows below it are goals until a construction lands; a landed row
says how it was obtained.

## Scenario

Cipher suite 1 (`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` — every
primitive fixed-length), 3–5-byte basic-credential identities, the test
members' standard capability lists (versions, suites, credentials
populated; extensions and proposals empty). Sizes are of the full
`MLSMessage` envelope, wire-ready. "One rotation" = an empty commit with a
full UpdatePath in a 2-member group: the operation a member performs to
rotate its own keys, and the operation the SlimMLS and multi-group drafts
exist to make cheaper.

## Baseline (RFC 9420, this implementation)

| message | bytes |
|---|---|
| KeyPackage | 275 |
| Add commit (1 → 2 members, full path) | 682 |
| Welcome (one new member) | 795 |
| **Rotation commit (empty, full path, 2 members)** | **491** |

One rotation carries **2 signatures** — the framing signature over
`FramedContentTBS` and the UpdatePath leaf's `LeafNodeTBS` signature, both
64-byte Ed25519, asserted by byte length rather than presence flags.

## The row that motivates the drafts

TwoMLS runs four parallel MLS groups per session (two send groups x
classical/PQ halves). The same identity rotation therefore costs, today:

| construction | leaf sigs | framing sigs | total | wire bytes |
|---|---:|---:|---:|---:|
| RFC 9420 baseline, 4 groups (arithmetic over the measured single-group rotation; no four-group harness yet) | 4 | 4 | **8** | 1,964 |
| single-signature (`MLS.Slim`, arithmetic over the measured single-group rotation, carrier included) | 4 | 0 | **4** | 2,748 |
| shared leaf (phase 9 target) | 1 | 4 | 5 | — |
| both (the draft candidate) | 1 | 0 | **1** | — |

The dashes are the point of phases 8–9: they get filled by measurement,
not estimation, as each construction lands — and re-measured at ML-DSA-65
sizes in phase 10, where the byte column is what changes dramatically
(an Ed25519 signature is 64 bytes; an ML-DSA-65 signature is 3,309).

Suite-1 sizes are exact and asserted; other suites differ only by their
fixed primitive sizes (P-521 signatures are variable-length DER on this
stack, which is why the pinned suite is 1).

## `MLS.Slim` (draft-robert-mls-slim-01, this implementation)

`SlimBenchmarkTests` asserts every figure in this table exactly, in the
baseline's scenario with one difference: every leaf's capabilities list
`slim_mls` (required to create a Slim group) and `app_data_dictionary`
(required of a leaf that carries one, as every SlimKeyPackage leaf does),
4 bytes the baseline's leaves do not have. Commits use public-message
framing. The Welcome encrypts its GroupInfo.

A Slim message names its keys, credentials, HPKE ciphertexts and signatures
by reference. The objects themselves travel in a `LargeObjectCarrier` beside
it, which the delivery service may trim per recipient, "e.g., to omit objects
the recipient already has cached" (-01 §6.1). So the carrier is measured
separately, as its §6.1 struct encoding with no wrapper (-01 defines none),
and the column below is what this implementation emits: every object the
message's own fields reference. A ratchet tree inside the Welcome's encrypted
GroupInfo is not counted (see below).

| message | message bytes | carrier bytes (as emitted) |
|---|---:|---:|
| KeyPackage | 256 | 178 |
| Add commit (1 → 2 members, full path) | 646 | 352 |
| Welcome (one new member) | 897 | 5 (empty) |
| **Rotation commit (empty, full path, 2 members)** | **424** | 263 |

A joiner also needs the objects the group's tree references, which the
delivery service supplies from its cache. They are not in the Welcome's
carrier and not in the table.

One rotation carries **1 signature**, a 64-byte Ed25519 one in the carrier: the
UpdatePath leaf's. A path commit that keeps its signature key omits the framing
signature (-01 §9.2), and the leaf's `OuterUpdateHash` binds the commit instead
(-01 §9.4); `SingleSignatureTests` asserts the absence and the hash. The
HPKE path secrets are encrypted under a context that hashes the committer's
leaf as blank, so the leaf can be signed over the ciphertexts; this package's
experimental choice, recorded in [`README.md`](README.md). The single-signature
row above is four such rotations, 4 x (424 + 263) bytes with the carrier
counted; the baseline's 1,964 has its objects inline, so the byte columns are
not directly comparable.
