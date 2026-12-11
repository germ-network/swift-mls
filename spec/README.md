# Specifications

## The specification is the contract

Where these documents and the code disagree, the specification is right and the
code has a bug.

That rule is what makes this directory worth publishing rather than merely
open: an independent implementation should be able to interoperate from the
specification alone, without reading the Swift.

## Documents

| document | covers |
|---|---|
| [`conformance.md`](conformance.md) | What `MLS.RFC9420` actually verifies, per official test vector, and what it does not |
| [`snapshot.md`](snapshot.md) | The `MLS.RFC9420` Snapshot (persisted group state) format and the Transition persistence contract — **draft** |
| [`snapshot-slim.md`](snapshot-slim.md) | The `MLS.Slim` Snapshot format, reusing `snapshot.md`'s layout — **draft**, no stability across draft revisions |

RFC 9420 itself is the specification for the `MLS.RFC9420` profile; *profile*
documents appear here only for profiles that are not an existing RFC or draft.
`conformance.md` is not a profile document — it is the coverage accounting the
maturity table below demands, and it exists because "verified against the
official test vectors" is a claim that has to be auditable to mean anything.

## Maturity

Each profile states its own maturity, and the bar is deliberately explicit:

| level | meaning |
|---|---|
| **conformant** | implements a published RFC; verified against the official test vectors and against at least one independent implementation |
| **tracking** | implements someone else's draft; follows it, does not extend it |
| **experimental** | our own scheme; **the security argument has not been reviewed by anyone who did not write it**. Not fit to deploy |

A profile that changes what a signature covers stays **experimental** until that
review happens, however well its tests pass. Test vectors demonstrate agreement
between implementations; they do not demonstrate that the scheme is sound.

Current levels:

| profile | level | why |
|---|---|---|
| `MLS.RFC9420` | **conformant** — core group lifecycle | Both clauses met: every official vector in scope is consumed and asserted against, and the mlswg gRPC harness runs this profile against mls-rs under the mlswg Go test-runner, agreeing in both directions on every feature both stacks implement. The qualifier is load-bearing — ReInit, branching, external join/commit, external senders, and self-proposed Updates are deferred and refused explicitly. Persistence is outside the claim entirely: [`snapshot.md`](snapshot.md) is draft and its vectors do not yet exist. See [`conformance.md`](conformance.md) |
| `MLS.Slim` | **experimental** | Pinned to draft-robert-mls-slim-01; no wire or state stability is promised across draft revisions. Implements the -01 §9.4 single-signature commit: a path commit that keeps its signature key omits its framing signature (-01 §9.2) and the path leaf's `OuterUpdateHash` binds the commit. To make that signable, the path-secret HPKE context hashes the committer's leaf as blank, a deliberate departure from RFC 9420 §7.6 and §12.4.1 whose security argument has not been reviewed by anyone who did not write it (see [Working interpretations](#mlsslim-working-interpretations-of--01)). The rules the draft leaves open are working interpretations, listed under [Not yet specified](#not-yet-specified). Vectors this profile emits are in `Tests/MLSVectorSupport/Vectors/slim-01/`; there are no official ones |

The bar is only worth stating if it is applied to us too, which cuts both ways:
this profile withheld the label until interop actually ran, and now carries it
with the scope qualifier rather than unqualified. "Conformant" here means
*conformant at what it claims to do* — a deployment needing any deferred
feature is outside the claim, and `conformance.md` enumerates which.

## Not yet specified

No profile of our own has landed yet, so there is no profile text to write.
For `MLS.RFC9420`, the open questions are about *coverage*, not specification,
and live in [`conformance.md`](conformance.md):

- Zeroization: the retained secrets (the key-schedule epoch fan-out, retained
  resumption PSKs, HPKE and signature private keys, the per-message secret store, and the KDF
  derivation seam) are held in zeroizing storage, and so are caller-supplied
  seeds and in-flight TreeKEM material — the epoch-secret seed, the
  commit-path secret chain, and a Welcome's path secret; what remains in
  `Data` is the terminal AEAD/HPKE/wire material a secret must become to cross
  those seams. No test vector can detect either state. See `SECURITY.md` for
  the ceiling this buys and what it does not.
- Rejection-path coverage bounded by the absence of a committer's signing key
  in any official vector.

### `MLS.Slim`: working interpretations of -01

draft-robert-mls-slim-01 leaves these rules open. Each is this package's
reading, not the draft's, and is documented as such where it is implemented;
the code points and labels live in `MLS.Slim.Draft01`. A later draft revision
may settle any of them differently.

- **`HashWithLabel`** (used in -01 §7.1, defined nowhere): RFC 9420 §5.2's
  RefHash shape, `Hash(struct { opaque label<V> = "MLS 1.0 " + label;
  opaque value<V>; })`.
- **Reference inputs** (-01 §4, "Inputs are TLS-encoded"): the value hashed
  for an `opaque<V>` object (HPKE key, signature key, signature) includes its
  length prefix.
- **Slim `ProposalRef`** (-01 §9 keeps RFC 9420's `ProposalOrRef`): RFC 9420
  §5.2's `MakeProposalRef`, label `"MLS 1.0 Proposal Reference"`, over the
  encoded slim `AuthenticatedContent`.
- **Component ids** (-01 §7.2, "component identifier TBD"): `OuterKeyPackageHash`
  is `0x8001`, the first private-use value of draft-ietf-mls-extensions-09 §7.5;
  `OuterUpdateHash` (-01 §9.4) is `0x8002`, the next.
- **`SlimFramedContentTBH` context** (-01 §9.4 names only "GroupContext"): the
  GroupContext of the epoch the commit is framed in, the one before the commit.
- **Blank-leaf path encryption** (this package's experimental choice, a
  departure from RFC 9420 §7.6 and §12.4.1): the HPKE context for the path
  secrets is the provisional GroupContext whose tree hash has the committer's
  leaf blanked, so the path leaf can be signed over the ciphertexts that
  `OuterUpdateHash` (-01 §9.4) binds. `MLS.RFC9420` is unchanged.
- **`leaf_node_index` Welcome recipients** (-01 §8.2 names no key): the entry
  is encrypted to the recipient leaf's HPKE encryption key.
- **The `slim_mls` extension body** (-01 §12 gives none): empty
  `extension_data`. The creator's leaf, a joiner's own leaf, every added
  KeyPackage's leaf, every Update proposal's leaf and every commit path leaf
  must list `slim_mls` in their capabilities, and a GroupContextExtensions
  proposal may not drop it; -01 §12 states neither rule.
- **A `key_package` leaf in a group's tree**: -01 §7.1 takes the batch
  signature's version and cipher suite from the enclosing KeyPackage, which a
  tree leaf no longer has. They are MLS 1.0 and the group's suite, the values
  RFC 9420 §12.1.1 fixed when the member was added.
- **Credentials a joiner needs** (-01 §10.1, "the public keys and credentials
  the joiner needs immediately"): every member's signature key, credential
  and leaf signature, because RFC 9420 §12.4.3.1 has the joiner verify every
  leaf. HPKE keys may still arrive later.
- **Leaf signature checks**: an `update` or `commit` leaf is checked by its own
  signature at its placement (-01 §5.1); a `key_package` leaf, always by its
  Merkle proof and batch signature. Package-internal API lets one group replace
  the check of a leaf that arrives by `update` or in a key package, for a
  consumer that copies a leaf signed for another group; a commit's path leaf is
  always checked by the standard rule, and the public API always uses -01's.
- **`LargeObjectCarrier` on the wire** (-01 §6.1 defines no wrapper): this
  package encodes it as the bare §6.1 struct and leaves its delivery to the
  application.

Profile-level open questions for `MLS.MultiGroup` will be listed here when it
lands.
