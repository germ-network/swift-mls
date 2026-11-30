import MLSCodec
import MLSTreeKEM
import MLSVocabulary

extension MLS.GroupEngine {
	/// RFC 9420 §7.3's policy half — everything except the signature and
	/// §5.3.1 credential validation (an application concern; credentials
	/// here are opaque by design).
	///
	/// `currentTime` nil skips the lifetime range check. That is the
	/// deliberate receive-path default, not an oversight: §7.3 makes the
	/// receive-side lifetime check RECOMMENDED, explicitly not mandatory
	/// ("the LeafNode might have expired in the time between when the
	/// message was sent and when it was received") — and concretely,
	/// hundreds of official-vector leaves carry a `not_after` in 2024, so
	/// a "now" default would fail the conformance gate on expired but
	/// otherwise valid history.
	///
	/// `maxTotalLifetime` nil skips §7.2's maximum-total-lifetime bound.
	/// Also deliberate: §7.2 makes the maximum an *application* MUST
	/// ("Applications MUST define a maximum total lifetime"), and most
	/// official-vector leaves carry `not_after == UInt64.max`, so any
	/// library-chosen default would both usurp the application's decision
	/// and fail the gate.
	package static func validateLeafPolicy<Slot>(
		_ leaf: LeafView<Slot>,
		in context: LeafPolicyContext<Slot>,
		roster: LeafPolicyRoster,
		currentTime: UInt64?,
		maxTotalLifetime: UInt64?
	) throws {
		// §7.3: "Verify that the extensions in the LeafNode are supported
		// by checking that the ID for each extension in the extensions
		// field is listed in the capabilities.extensions field" — with
		// §7.2's default types exempt (see `defaultExtensionTypes`).
		for ext in leaf.extensions {
			guard
				MLS.defaultExtensionTypes.contains(ext.type)
					|| leaf.capabilities.extensions.contains(ext.type)
			else {
				throw MLS.GroupError.unsupportedExtensionInLeaf(ext.type)
			}
		}

		// §7.3: the leaf's own credential type must be in its own
		// capabilities (a leaf that doesn't support its own credential is
		// incoherent), and — mutual support — supported by every member,
		// while this leaf supports every credential type in use.
		let ownType = credentialType(of: leaf.credential)
		guard leaf.capabilities.credentials.contains(ownType) else {
			throw MLS.GroupError.credentialTypeNotInOwnCapabilities
		}
		for member in roster.memberCapabilities where !member.credentials.contains(ownType)
		{
			throw MLS.GroupError.credentialTypeUnsupportedByMember
		}
		for inUse in roster.memberCredentialTypes
		where !leaf.capabilities.credentials.contains(inUse) {
			throw MLS.GroupError.memberCredentialUnsupportedByLeaf
		}

		// §7.3: required_capabilities. Default extension/proposal types
		// exempt per §11.1; credential types never exempt.
		if let required = roster.groupRequirements {
			for type in required.extensionTypes
			where
				!MLS.defaultExtensionTypes.contains(type)
				&& !leaf.capabilities.extensions.contains(type)
			{
				throw MLS.GroupError.requiredCapabilitiesNotMet
			}
			for type in required.proposalTypes
			where
				!MLS.defaultProposalTypes.contains(type)
				&& !leaf.capabilities.proposals.contains(type)
			{
				throw MLS.GroupError.requiredCapabilitiesNotMet
			}
			for type in required.credentialTypes
			where !leaf.capabilities.credentials.contains(type) {
				throw MLS.GroupError.requiredCapabilitiesNotMet
			}
		}

		// §7.3: the source discriminator, and Update's changed-key rule.
		switch (context, leaf.source) {
		case (.keyPackage, .keyPackage), (.commitUpdatePath, .commit), (.treeWalk, _):
			break
		case (.updateProposal(let replacedKey), .update):
			guard leaf.encryptionKey != replacedKey else {
				throw MLS.GroupError.updateDidNotChangeEncryptionKey
			}
		case (.keyPackage, _), (.commitUpdatePath, _), (.updateProposal, _):
			throw MLS.GroupError.wrongLeafNodeSource
		}

		// §7.3 lifetime bullets — see the doc comment for why both
		// bounds are optional.
		if case .keyPackage(let lifetime) = leaf.source {
			if let now = currentTime {
				guard lifetime.notBefore <= now, now <= lifetime.notAfter else {
					throw MLS.GroupError.leafNodeLifetimeOutOfRange
				}
			}
			if let maxTotal = maxTotalLifetime {
				let total = lifetime.notAfter.subtractingReportingOverflow(
					lifetime.notBefore)
				guard !total.overflow, total.partialValue <= maxTotal else {
					throw MLS.GroupError.leafNodeLifetimeTooLong
				}
			}
		}
	}

	static func credentialType(of credential: MLS.Credential) -> MLS.CredentialType {
		switch credential {
		case .basic: MLS.CredentialType(.basic)
		case .other(let type, _): type
		}
	}
}
