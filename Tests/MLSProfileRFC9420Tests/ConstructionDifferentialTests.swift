import Foundation
import Testing

@testable import MLSProfileRFC9420

/// The engine-built commit against the previous in-profile construction.
/// Both runs share one provider that memoises `hpkeSeal` by its inputs and
/// one signer that memoises by (role, content), with the same
/// `CommitRandomness` and `reuseGuard`. The second run replays the first's
/// ciphertexts and signatures, so any change in what is sealed or signed,
/// or in what order, shows as a byte difference.
@Suite struct ConstructionDifferentialTests {
	enum Case: CaseIterable {
		case pathCommit
		case pathlessCommit
		case addWithWelcome
		case credentialRotation
		case siblingMemberships
	}

	/// The sealed message, Welcome, new context and ordered (role, content)
	/// signing requests are byte-equal across the two constructions, under
	/// both handshake framings.
	@Test(
		.disabled("pending implementation"),
		arguments: Case.allCases, [false, true])
	func engineConstructionMatchesProfileConstruction(
		_ scenario: Case, publicFraming: Bool
	) throws {}
}
