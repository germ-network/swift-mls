# Snapshot — persisted group state for `MLS.Slim`

**Status: draft, no stability across revisions of draft-robert-mls-slim.**
This document specifies the persisted state of an `MLS.Slim` group beside
[`snapshot.md`](snapshot.md), which specifies the `MLS.RFC9420` format and
whose layout it reuses where the state coincides. Where this document and the
code disagree, this document is right and the code has a bug.

Working interpretations are labelled **this package's reading, not the
draft's**: draft-robert-mls-slim-01 does not specify persistence.

## 1. What is reused

By reference, unchanged, from [`snapshot.md`](snapshot.md):

- §2 scope: what a snapshot contains and does not (no signature private key,
  no proposal store, no pre-published KeyPackages);
- §3 and §3.1 encoding and cryptographic lengths: deterministic CBOR, integer
  keys in increasing order, strict decode, `Nh`/`Nk`/`Nn`/`Nsk`;
- §4.1.1 `Core`, except `ratchet_tree` (§2), and §4.1.2 `LocalClient`, whose
  leaf is named by `leaf_index` (§2) rather than a `local_clients` key; §4.2 `EpochSecrets`, §4.3
  `MessageSecretStore`, §4.4 `Retention`, §4.5 `Config` (always absent) and
  §4.6 Exporter Tree;
- §7 security considerations: the consumer seals the archive.

## 2. Top level

```
Snapshot = {
    0: format          ; uint, 0x10001
    1: core            ; Core (snapshot.md §4.1.1)
    2: leaf_index      ; uint < 2^32, this member's leaf
    3: local_client    ; LocalClient (snapshot.md §4.1.2)
    4: objects         ; bstr, TLS LargeObjectCarrier (§4)
}
```

- A Slim group has exactly one local client, so `local_client` is a single
  value and `leaf_index` its identity, where an `MLS.RFC9420` snapshot holds a
  one-entry map keyed by leaf index. `leaf_index` MUST name a non-blank leaf of
  the tree.
- `core.ratchet_tree` holds the `slim_ratchet_tree` extension content (-01
  §13: `optional<SlimNode> slim_ratchet_tree<V>`) instead of RFC 9420's
  `ratchet_tree`. A decoder parses it strictly, rejects trailing blank
  nodes, and rejects an empty tree, a leaf at a parent position and a parent
  at a leaf position.
- `core.config` MUST be absent.

## 3. Format value

`format` is `0x10001`. It is this package's value, not a draft-robert-mls-slim-01
code point. It is disjoint from `MLS.RFC9420`'s formats (1 and 2), so each
profile rejects the other's archive as an unsupported format. A decoder reads
`format`, the first map entry, before the rest of the item and rejects any
other value (snapshot.md §5).

## 4. Objects

A leaf in a `slim_ratchet_tree` carries references, not credentials,
signature keys or signatures, and the member views the group computes from
the tree need the objects those references name. `objects` holds them: one TLS
`LargeObjectCarrier` (-01 §6.1) with exactly the objects that the tree
references and that this member holds:

- `credentials`, `signature_public_keys` and `signatures`: one per distinct
  object the tree's leaves reference (each leaf's credential, signature key
  and leaf or batch signature);
- `hpke_public_keys`: each HPKE key the member holds for a node of the tree.
  A key the member does not hold is absent, and restores as unresolved (-01
  §8.1, §9.5, §10.1), exactly as before the archive was taken;
- `hpke_ciphertexts`: always empty.

The carrier is canonical, so equal state encodes to equal bytes. Each list
has no duplicates and is sorted ascending by bytewise comparison of each
object's full TLS encoding (a shorter encoding that is a prefix of a longer
one sorts first).

A decoder MUST reject, as an inconsistent store:

- a credential, signature key or signature that a leaf references and
  `objects` lacks;
- an object that no node of the tree references;
- a carrier that is not canonical (a duplicate, a list out of order, any
  `hpke_ciphertexts`);
- an `objects` value that is not a well-formed carrier.

**This package's reading, not the draft's:** the canonical form is this
format's own rule; -01 §6.1 imposes no order or uniqueness on a carrier. Restore
rebuilds the member views, the HPKE keys and the signatures by reference and
does not verify a leaf signature, a parent hash or the tree hash again: the
archive is this member's own state, already verified when it was received,
and (as with `MLS.RFC9420`) sealed by the consumer.

## 5. Restore order

Checks run in this order, so the same defect always fails with the same error:

1. `format` (§3).
2. The whole item, decoded strictly under §3 and this schema: an unknown key,
   a wrong type or a `leaf_index` of 2^32 or more fails here.
3. The core: `config` absent; `group_context` decode and epoch bound (snapshot.md
   §4.1.1); the cipher suite matches the restoring provider's;
   `interim_transcript_hash` and epoch-secret lengths; then the tree step, in
   this order:
   1. `objects` parses as a carrier;
   2. `ratchet_tree` parses, is not empty and has no trailing blank node;
   3. each leaf is resolved from `objects`, in node order (a reference no
      object can match fails here);
   4. node kinds are checked;
   5. any credential, signature key or signature a leaf references that
      `objects` lacks fails as an inconsistent store;

   then the retained epochs' resumption PSKs and message secrets, and the
   Exporter Tree.
4. The local client against the tree: `leaf_index` names a non-blank leaf, every
   secret key lies on its direct path at a non-blank node, every length
   matches the suite.
5. The objects against the restored group: exactly the canonical set of §4.

No group exists until every step passes.

## 6. Not archived

- A message held pending its objects and a commit validated but not yet
  applied. A restart before their retry or apply loses them.
- The caller's policies (how leaves are authenticated, how custom proposals
  are read, the post-commit check): supplied again at restore, and every
  member of a group must supply the same ones.
- Everything excluded by snapshot.md §2.

## 7. Conformance

`SnapshotGoldenTests` in `MLSProfileSlimTests` pins the encoding of a fully
populated snapshot. There are no vectors from an independent implementation.
