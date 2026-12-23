import Foundation
import MLSCodec
import MLSGroupEngine
import MLSVocabulary
import Testing

/// RFC 9420 §7.3's policy checks, decided over a `LeafView` with no profile.
@Suite struct LeafPolicyTests {
	private let customExtension = MLS.ExtensionType(rawValue: 0xF001)
	private let customProposal = MLS.ProposalType(rawValue: 0xF002)

	private func validate(
		_ view: MLS.GroupEngine.LeafView<TagSlot>,
		in context: MLS.GroupEngine.LeafPolicyContext<TagSlot> = .keyPackage,
		roster: MLS.GroupEngine.LeafPolicyRoster = syntheticRoster(),
		currentTime: UInt64? = nil, maxTotalLifetime: UInt64? = nil
	) throws {
		try MLS.GroupEngine.validateLeafPolicy(
			view, in: context, roster: roster, currentTime: currentTime,
			maxTotalLifetime: maxTotalLifetime)
	}

	@Test
	func extensionMustBeInOwnCapabilitiesUnlessDefault() throws {
		let unlisted = MLS.Extension(type: customExtension, data: Data())
		#expect(throws: MLS.GroupError.unsupportedExtensionInLeaf(customExtension)) {
			try validate(syntheticView(extensions: [unlisted]))
		}
		try validate(
			syntheticView(
				extensions: [unlisted], capabilityExtensions: [customExtension]))
		let defaulted = MLS.Extension(type: MLS.ExtensionType(.applicationID), data: Data())
		try validate(syntheticView(extensions: [defaulted]))
	}

	@Test
	func credentialTypeMustBeMutuallySupported() throws {
		let x509 = MLS.CredentialType(.x509)
		#expect(throws: MLS.GroupError.credentialTypeNotInOwnCapabilities) {
			try validate(
				syntheticView(credential: .other(type: x509, data: Data())))
		}
		let basicOnly = syntheticView().capabilities
		#expect(throws: MLS.GroupError.credentialTypeUnsupportedByMember) {
			try validate(
				syntheticView(
					credential: .other(type: x509, data: Data()),
					credentials: [x509]),
				roster: syntheticRoster(capabilities: [basicOnly]))
		}
		#expect(throws: MLS.GroupError.memberCredentialUnsupportedByLeaf) {
			try validate(
				syntheticView(), roster: syntheticRoster(credentialTypes: [x509]))
		}
		try validate(
			syntheticView(credentials: [MLS.CredentialType(.basic), x509]),
			roster: syntheticRoster(credentialTypes: [x509], capabilities: [basicOnly]))
	}

	@Test
	func requiredCapabilitiesExemptDefaultTypesButNotCredentials() throws {
		let exempt = MLS.RequiredCapabilities(
			extensionTypes: [MLS.ExtensionType(.ratchetTree)],
			proposalTypes: [MLS.ProposalType(.add)])
		try validate(syntheticView(), roster: syntheticRoster(requirements: exempt))

		for required in [
			MLS.RequiredCapabilities(extensionTypes: [customExtension]),
			MLS.RequiredCapabilities(proposalTypes: [customProposal]),
			MLS.RequiredCapabilities(credentialTypes: [MLS.CredentialType(.x509)]),
		] {
			#expect(throws: MLS.GroupError.requiredCapabilitiesNotMet) {
				try validate(
					syntheticView(),
					roster: syntheticRoster(requirements: required))
			}
		}
		try validate(
			syntheticView(
				credentials: [
					MLS.CredentialType(.basic), MLS.CredentialType(.x509),
				],
				capabilityExtensions: [customExtension],
				capabilityProposals: [customProposal]),
			roster: syntheticRoster(
				requirements: MLS.RequiredCapabilities(
					extensionTypes: [customExtension],
					proposalTypes: [customProposal],
					credentialTypes: [MLS.CredentialType(.x509)])))
	}

	@Test
	func sourceMustMatchWhereTheLeafWasFound() throws {
		let lifetime = MLS.Lifetime(notBefore: 0, notAfter: .max)
		let keyPackage = syntheticView(source: .keyPackage(lifetime))
		let update = syntheticView(source: .update)
		let commit = syntheticView(source: .commit(parentHash: Data()))
		let replaced = TagSlot(Data("old".utf8))

		try validate(keyPackage, in: .keyPackage)
		try validate(commit, in: .commitUpdatePath)
		try validate(update, in: .updateProposal(replacedKey: replaced))
		for view in [keyPackage, update, commit] { try validate(view, in: .treeWalk) }

		let wrong:
			[(
				MLS.GroupEngine.LeafView<TagSlot>,
				MLS.GroupEngine.LeafPolicyContext<TagSlot>
			)] = [
				(update, .keyPackage), (commit, .keyPackage),
				(keyPackage, .commitUpdatePath), (update, .commitUpdatePath),
				(keyPackage, .updateProposal(replacedKey: replaced)),
				(commit, .updateProposal(replacedKey: replaced)),
			]
		for (view, context) in wrong {
			#expect(throws: MLS.GroupError.wrongLeafNodeSource) {
				try validate(view, in: context)
			}
		}
	}

	@Test
	func updateMustChangeEncryptionKey() throws {
		let update = syntheticView(key: "same", source: .update)
		#expect(throws: MLS.GroupError.updateDidNotChangeEncryptionKey) {
			try validate(update, in: .updateProposal(replacedKey: update.encryptionKey))
		}
		try validate(update, in: .updateProposal(replacedKey: TagSlot(Data("other".utf8))))
	}

	@Test
	func lifetimeIsCheckedOnlyWhenBoundsAreGiven() throws {
		let view = syntheticView(
			source: .keyPackage(MLS.Lifetime(notBefore: 100, notAfter: 200)))
		try validate(view)
		try validate(view, currentTime: 100)
		try validate(view, currentTime: 200)
		for now: UInt64 in [99, 201] {
			#expect(throws: MLS.GroupError.leafNodeLifetimeOutOfRange) {
				try validate(view, currentTime: now)
			}
		}
		try validate(view, maxTotalLifetime: 100)
		#expect(throws: MLS.GroupError.leafNodeLifetimeTooLong) {
			try validate(view, maxTotalLifetime: 99)
		}
		let inverted = syntheticView(
			source: .keyPackage(MLS.Lifetime(notBefore: 5, notAfter: 1)))
		#expect(throws: MLS.GroupError.leafNodeLifetimeTooLong) {
			try validate(inverted, maxTotalLifetime: .max)
		}
		try validate(
			syntheticView(source: .update),
			in: .updateProposal(replacedKey: TagSlot(Data())),
			currentTime: 1_000, maxTotalLifetime: 0)
	}
}
