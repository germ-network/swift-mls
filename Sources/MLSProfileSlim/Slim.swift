import MLSCodec

/// SlimMLS — `draft-robert-mls-slim` is the normative authority for everything
/// under `MLS.Slim`. The profile replaces large inline objects (keys,
/// credentials, ciphertexts, signatures) with hash references and resolves
/// them through separate retrieval channels.
///
/// Tracked revision: **draft-robert-mls-slim-01**, marked *experimental*: its
/// commits' path-secret context departs from RFC 9420, and that scheme's
/// security argument has not been reviewed independently. There is no wire- or
/// state-stability guarantee across draft revisions, and every
/// draft-assigned label and code point lives in ``MLS/Slim/Draft01`` so a
/// revision bump touches one place.
///
/// Wire form vs resolved form: a slim structure carries a ``MLS/Slim/Ref`` —
/// the wire form, `opaque<V>` hash bytes. The object it names is the resolved
/// form, obtained only through ``MLS/Slim/LargeObjectResolver``, which hands
/// out an object solely when its recomputed reference equals the one asked
/// for. Nothing converts a wire-form ref to its object any other way.
extension MLS {
	public enum Slim {}
}
