import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSGroupEngine
import MLSProfileSlim
import MLSVocabulary
import Testing

/// Slim leaf authentication (-01 §5.1, §7.1).
@Suite struct LeafAuthenticationTests {
	@Test(
		"An update or commit leaf verifies at the group and leaf index it signed",
		arguments: Fixture.suites)
	func updateAndCommitLeavesVerifyAtTheirPlacement(suite: MLS.CipherSuite) throws {
		Issue.record("pending implementation")
	}

	@Test("An update or commit leaf fails at another group or leaf index")
	func wrongGroupOrIndexFails() throws {
		Issue.record("pending implementation")
	}

	@Test(
		"A key_package leaf verifies by its Merkle proof and the batch signature",
		arguments: Fixture.suites)
	func keyPackageLeafVerifiesByProofAndBatchSignature(suite: MLS.CipherSuite) throws {
		Issue.record("pending implementation")
	}

	@Test("A key_package leaf with a tampered proof fails")
	func tamperedProofFails() throws {
		Issue.record("pending implementation")
	}

	@Test("A key_package leaf whose batch signature is not over its root fails")
	func forgedBatchSignatureFails() throws {
		Issue.record("pending implementation")
	}

	@Test("A key_package leaf in a tree verifies under the group's version and cipher suite")
	func treeLeafBatchUsesGroupCipherSuite() throws {
		Issue.record("pending implementation")
	}

	@Test("A replacement authentication alone decides an update or commit leaf")
	func overrideReplacesUpdateAndCommitSignatureCheck() throws {
		Issue.record("pending implementation")
	}

	@Test("A key_package leaf is checked by proof and batch signature, never an override")
	func overrideNeverAppliesToKeyPackageLeaves() throws {
		Issue.record("pending implementation")
	}
}
