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
| `MLS.Slim` | **tracking** — one declared deviation | Follows draft-robert-mls-slim-01, with one declared deviation: every commit carries a framing signature, including a path commit under an unchanged signature key, where -01 §9.2 requires it absent (the §9.4 single-signature construction is not implemented, and a received commit without a framing signature is rejected). Pending a fix in the draft. Several rules the draft leaves open are working interpretations, each marked as this package's reading in its documentation |

The bar is only worth stating if it is applied to us too, which cuts both ways:
this profile withheld the label until interop actually ran, and now carries it
with the scope qualifier rather than unqualified. "Conformant" here means
*conformant at what it claims to do* — a deployment needing any deferred
feature is outside the claim, and `conformance.md` enumerates which.

## Not yet specified

No profile of our own has landed yet, so there is no profile text to write.
The open questions that exist today are about *coverage*, not specification,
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

Profile-level open questions will be listed here as `MLS.Slim` and
`MLS.MultiGroup` land.
