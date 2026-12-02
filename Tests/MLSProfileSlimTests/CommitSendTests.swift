import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import MLSVocabulary
import Testing

/// Sending a commit: framing, signatures and the outgoing carrier.
@Suite struct CommitSendTests {
	@Test(
		"a public commit's framing signature is a signature_ref whose bytes are in the carrier",
		.disabled("Pending implementation"))
	func publicCommitUsesSignatureRefInCarrier() throws {}

	@Test(
		"a private commit's framing signature is inline and its carrier holds no framing signature",
		.disabled("Pending implementation"))
	func privateCommitSignsInline() throws {}

	@Test(
		"a path commit with an unchanged signature key still carries a framing signature",
		.disabled("Pending implementation"))
	func commitAlwaysCarriesFramingSignature() throws {}

	@Test(
		"every reference in a sent commit resolves from its carrier",
		.disabled("Pending implementation"))
	func carrierResolvesEveryReference() throws {}

	@Test(
		"a commit without randomness has no path when the proposals allow it",
		.disabled("Pending implementation"))
	func pathlessCommitWhenAllowed() throws {}

	@Test(
		"a commit without randomness throws pathRequired for an empty or path-requiring proposal list",
		.disabled("Pending implementation"))
	func pathRequiredWithoutRandomness() throws {}

	@Test(
		"a rotating commit signs the path leaf with the new key and the framing with the old",
		.disabled("Pending implementation"))
	func signatureKeyRotationSignsLeafWithNewKey() throws {}

	@Test(
		"committing returns the old epoch; applying its pending advances it",
		.disabled("Pending implementation"))
	func committingDoesNotAdvanceEpoch() throws {}

	@Test(
		"applying this member's own commit does not run the group's post-commit check",
		.disabled("Pending implementation"))
	func ownCommitSkipsPostCommitCheck() throws {}
}
