import Foundation
import MLSCodec
import MLSCrypto
import Testing

@testable import MLSProfileRFC9420

/// RFC 9420 §12.3: a receiver adopts a GroupContextExtensions proposal's
/// extensions as the new epoch's, so its key schedule and confirmation tag
/// agree with the committer's.
@Suite struct ReceivedContextExtensionsTests {
	@Test("a received GroupContextExtensions commit installs its extensions")
	func receivedCommitAdoptsProposedExtensions() throws {
		let provider = SelfInteropTests.provider
		let extType = MLS.RFC9420.ExtensionType(rawValue: 99)
		let alice = try SelfInteropTests.member("alice", capabilityExtensions: [extType])
		let bob = try SelfInteropTests.member("bob", capabilityExtensions: [extType])

		var groupA = try SelfInteropTests.createGroup(alice)
		let add = try groupA.commitAndApply(
			provider, proposals: [.proposal(.add(bob.keyPackage))],
			signingKey: alice.signingKey, randomness: .generate(provider))
		groupA = add.group
		var groupB = try MLS.RFC9420.Group.join(
			provider, welcome: try #require(add.welcome),
			credentials: bob.joinCredentials, psk: { _ in nil })

		var writer = MLS.Writer()
		try writer.encode(MLS.RFC9420.RequiredCapabilities(extensionTypes: [extType]))
		let proposed = [
			MLS.RFC9420.Extension(
				type: .init(.requiredCapabilities), data: Data(writer.bytes))
		]
		let gce = try groupA.commitAndApply(
			provider, proposals: [.proposal(.groupContextExtensions(proposed))],
			signingKey: alice.signingKey, randomness: .generate(provider))
		groupA = gce.group
		try SelfInteropTests.processPrivate(&groupB, provider, gce.commit)

		#expect(groupB.context.extensions == proposed)
		SelfInteropTests.assertConverged(groupA, groupB)
	}
}
