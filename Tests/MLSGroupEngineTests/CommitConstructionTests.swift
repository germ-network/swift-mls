import Foundation
import MLSCrypto
import MLSGroupEngine
import MLSTreeKEM
import MLSVocabulary
import SecretBytes
import Testing

/// Commit construction over a profile that is not RFC 9420: the order the
/// engine calls the profile's closures in, and that what it builds is what a
/// receiving engine accepts.
@Suite struct CommitConstructionTests {
	/// The committer's own delta matches what another membership derives by
	/// processing the same commit: same new context (so the provisional tree
	/// hash covered the signed leaf), tree and commit secret.
	@Test(.disabled("pending implementation"))
	func constructedCommitValidatesAtAnotherMembership() throws {}

	/// The parent hash handed to `signLeaf` is the one the installed leaf
	/// carries.
	@Test(.disabled("pending implementation"))
	func leafSigningFollowsParentHash() throws {}

	/// A path leaf key equal to the committer's current key is refused before
	/// `signLeaf` is called.
	@Test(.disabled("pending implementation"))
	func reusedCommitterKeyRefusalPrecedesLeafSigning() throws {}

	/// A path key already in the tree is refused before `signLeaf` is called.
	@Test(.disabled("pending implementation"))
	func freshnessRefusalPrecedesLeafSigning() throws {}

	/// An invalid caller-supplied leaf key is refused before `signLeaf` is
	/// called, after the freshness check.
	@Test(.disabled("pending implementation"))
	func invalidLeafKeyRefusalFollowsFreshness() throws {}

	/// A leaf that fails signature verification is refused before it is
	/// installed, and `frame` is never called.
	@Test(.disabled("pending implementation"))
	func unverifiableSignedLeafPrecedesFraming() throws {}

	/// A copath recipient `keyFor` cannot resolve fails the commit with
	/// `unresolvedEncryptionKeys` before `frame` is called.
	@Test(.disabled("pending implementation"))
	func unresolvedRecipientKeyPrecedesFraming() throws {}

	/// `keyFor` is never asked for a leaf this commit adds.
	@Test(.disabled("pending implementation"))
	func addedLeafIsNeverAPathRecipient() throws {}

	/// `frame` receives exactly the leaf `signLeaf` returned and the path
	/// nodes, once; its bytes feed the confirmed transcript hash.
	@Test(.disabled("pending implementation"))
	func framingFollowsSignedLeaf() throws {}

	/// A pathless commit never calls `signLeaf`, frames with nil, and uses
	/// an all-zero commit secret.
	@Test(.disabled("pending implementation"))
	func pathlessCommitSignsNoLeaf() throws {}

	/// After a pathless commit the committer keeps its parent-node secret
	/// keys, so it can still decap a later path commit.
	@Test(.disabled("pending implementation"))
	func pathlessCommitKeepsCommitterParentKeys() throws {}

	/// After a path commit the committer's new leaf and node secret keys
	/// decap the next path commit from another member.
	@Test(.disabled("pending implementation"))
	func committerKeysDecapTheNextCommit() throws {}

	/// ReInit is refused before list validation and before any closure is
	/// called, and wins over ExternalInit in the same list.
	@Test(.disabled("pending implementation"))
	func reInitRefusalPrecedesListValidation() throws {}

	/// ExternalInit is refused before list validation and before any closure
	/// is called.
	@Test(.disabled("pending implementation"))
	func externalInitRefusalPrecedesListValidation() throws {}

	/// A custom proposal at a default type, or a custom and typed proposal at
	/// one code point, is refused before any closure is called.
	@Test(.disabled("pending implementation"))
	func customProposalTypeRefusalsPrecedeListValidation() throws {}

	/// Duplicate extension types in a GroupContextExtensions proposal are
	/// refused before its required capabilities are parsed.
	@Test(.disabled("pending implementation"))
	func duplicateExtensionTypeRefusalPrecedesRequirementsParse() throws {}

	/// A commit whose proposals need a path and has none is refused after
	/// PSK resolution.
	@Test(.disabled("pending implementation"))
	func pathRequiredByProposalsFollowsPskResolution() throws {}

	/// `requiresPath` without path randomness is refused as path-required.
	@Test(.disabled("pending implementation"))
	func requiresPathWithoutPathIsRefused() throws {}

	/// Every surviving local membership other than the committer decaps the
	/// path to the committer's commit secret.
	@Test(.disabled("pending implementation"))
	func otherLocalMembershipsDecapTheSamePath() throws {}

	/// A local membership the commit removes gets no keys.
	@Test(.disabled("pending implementation"))
	func removedLocalMembershipGetsNoKeys() throws {}

	/// A sibling membership that cannot decap fails the commit after `frame`.
	@Test(.disabled("pending implementation"))
	func siblingDecapFailureFollowsFraming() throws {}

	/// A migrated Update secret reaches a sibling membership's decap.
	@Test(.disabled("pending implementation"))
	func migratedUpdateSecretReachesSiblingDecap() throws {}

	/// An added leaf gets the path secret at its lowest common ancestor with
	/// the committer; a pathless commit gives none.
	@Test(.disabled("pending implementation"))
	func addedLeafGetsAncestorPathSecret() throws {}

	/// A committer that is not among `memberships` is refused.
	@Test(.disabled("pending implementation"))
	func committerOutsideMembershipsIsRefused() throws {}
}
