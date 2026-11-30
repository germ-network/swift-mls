import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSFraming
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary

extension MLS.GroupEngine.GroupProjection {
	/// The current, pre-commit roster's capabilities and credential types —
	/// one decode pass over every non-blank leaf, the updater's own (current,
	/// pre-replacement) leaf included. §7.3's mutual-support bullet is
	/// actually two clauses: this leaf's credential type must be supported
	/// by "all members of the group" (no exclusion stated), and this leaf's
	/// OWN capabilities must cover every credential type "currently in use
	/// by OTHER members" (explicitly excluding self). Including the
	/// updater's own leaf here is therefore STRICTER than that second
	/// clause's literal text, not looser — but it matches the first
	/// clause's unqualified "all members" and §13.3's "all members of the
	/// group support" (no "other" there either), so one roster serves both
	/// without special-casing which clause is being checked. (A LeafNode's
	/// own credential type must separately be listed in its OWN
	/// capabilities — §7.2 — but that's `validateLeafPolicy`'s
	/// `credentialTypeNotInOwnCapabilities` guard, not something roster
	/// inclusion achieves.)
	///
	/// Shared by `validateProposalList` — every arm, not just Update: the
	/// Add arm's `KeyPackage.validate` and the list-wide §12.2/§13.2
	/// non-default-type and §12.1.7 required-capabilities sweeps all consume
	/// this same roster — and, `@_spi(Migration)`, by
	/// `Group.insertMigratedOwnUpdate`'s §7.3 check. Both build the SAME
	/// roster from the SAME pre-commit tree, but not quite an identical
	/// predicate end to end: required capabilities come from
	/// `context.extensions` on the SPI path, versus `provisionalExtensions`
	/// (post any GroupContextExtensions proposal in the SAME resolved list)
	/// on receive. The by-leaf dictionary is exposed (not just the
	/// flattened capabilities list) because `validateProposalList` also
	/// needs it keyed, for the §12.2/§12.1.7 sweeps.
	package static func memberRoster(
		of tree: MLS.TreeKEM.RatchetTree<Slot>
	) throws -> (
		byLeaf: [MLS.LeafIndex: MLS.Capabilities], credentialTypes: Set<MLS.CredentialType>
	) {
		var byLeaf: [MLS.LeafIndex: MLS.Capabilities] = [:]
		var credentialTypes: Set<MLS.CredentialType> = []
		for (leafIndex, record) in tree.nonBlankLeaves() {
			let leaf = try view(decoding: record)
			byLeaf[leafIndex] = leaf.capabilities
			credentialTypes.insert(MLS.GroupEngine.credentialType(of: leaf.credential))
		}
		return (byLeaf, credentialTypes)
	}

	/// RFC 9420 §12.2's list rules and §12.1's per-proposal checks, judged
	/// against `tree` before any proposal applies. `groupRequirements` come
	/// from the group context extensions as a GroupContextExtensions proposal
	/// in this list would leave them. Returns each updated leaf's old and new
	/// view, in list order.
	///
	/// This is the authenticity payload of phase 6a as much as the policy
	/// one: before this pass, an Update's or Add's LeafNode was installed
	/// into the tree with **no signature check at all** -- `processing`
	/// takes the `ProposalStore` (proposal *and* sender) on trust, so an
	/// unverified leaf could enter the tree and every later message from
	/// that member would verify against a key nothing ever proved anyone
	/// holds.
	package static func validateProposalList(
		_ proposals: [(proposal: Proposal, sender: MLS.Sender)],
		committer: MLS.LeafIndex,
		tree: MLS.TreeKEM.RatchetTree<Slot>,
		groupContext: MLS.GroupContext,
		groupRequirements: MLS.RequiredCapabilities?,
		currentTime: UInt64?,
		provider: any MLS.CipherSuiteProvider
	) throws -> [(
		leaf: MLS.LeafIndex, old: MLS.GroupEngine.LeafView<Slot>,
		new: MLS.GroupEngine.LeafView<Slot>
	)] {
		// The old→new view for each Update, for the credential effects --
		// computed here because this is where the replaced leaf is already
		// decoded.
		var updateChanges:
			[(
				leaf: MLS.LeafIndex, old: MLS.GroupEngine.LeafView<Slot>,
				new: MLS.GroupEngine.LeafView<Slot>
			)] = []

		// One decode pass over the members, shared by every leaf check.
		// Indexed, because §12.1.7's membership sweep below needs to
		// exclude removed members and substitute updated leaves.
		let (memberCapabilitiesByLeaf, memberCredentialTypes) = try memberRoster(of: tree)
		let roster = MLS.GroupEngine.LeafPolicyRoster(
			groupRequirements: groupRequirements,
			memberCredentialTypes: memberCredentialTypes,
			memberCapabilities: Array(memberCapabilitiesByLeaf.values))
		let kinds = proposals.map { kind(of: $0.proposal) }

		var updatedOrRemoved: Set<MLS.LeafIndex> = []
		var seenPskIDs: Set<Data> = []
		var seenGroupContextExtensions = false
		var appDataUpdates: [MLS.Extensions.AppDataUpdate] = []
		// §12.2/§13.2 non-default-type support (below, after this loop): which
		// leaves this commit removes (exempt), and which non-default types the
		// list carries at all. Judged against `memberCapabilitiesByLeaf` as
		// already captured above -- the CURRENT, pre-commit leaves -- because
		// §12.2 (list validation) runs entirely before §12.3 ("Applying a
		// Proposal List") touches the tree; an updated member is judged by the
		// leaf it still has at validation time, not the replacement its own
		// Update carries.
		var removedLeavesInList: Set<MLS.LeafIndex> = []
		var nonDefaultProposalTypesUsed: Set<MLS.ProposalType> = []

		for (item, kind) in zip(proposals, kinds) {
			let wireType = proposalType(of: item.proposal)
			if !MLS.defaultProposalTypes.contains(wireType) {
				nonDefaultProposalTypesUsed.insert(wireType)
			}
			switch kind {
			case .add(let keyPackage, _):
				// §12.1.1 delegates to §10.1 wholesale; §10.1's own
				// bullets include the KeyPackage signature and the leaf's
				// §7.3 validity for a KeyPackage.
				try validateKeyPackage(
					keyPackage, groupContext: groupContext, roster: roster,
					currentTime: currentTime, provider: provider)

			case .update(let leaf):
				guard case .member(let updateSender) = item.sender else {
					throw MLS.GroupError.unsupportedSender
				}
				// §12.2: "It contains an Update proposal generated by the
				// committer." An inline Update is attributed to the
				// committer by construction, so an inline Update is
				// always invalid -- correct, not a bug: an Update in your
				// own commit is yours, and UpdatePath exists for that.
				guard updateSender != committer else {
					throw MLS.GroupError.updateByCommitter
				}
				// The membership lookup comes FIRST, and it is a read,
				// never a write: the replaced leaf is both the
				// `updateFromNonMember` guard (load-bearing -- see that
				// case's doc comment) and the input to §7.3's
				// changed-encryption-key rule.
				guard let replacedRecord = tree.leaf(at: updateSender) else {
					throw MLS.GroupError.updateFromNonMember(
						leaf: updateSender)
				}
				let replaced = try view(decoding: replacedRecord)
				guard updatedOrRemoved.insert(updateSender).inserted else {
					throw MLS.GroupError.duplicateProposalForLeaf(
						leaf: updateSender)
				}
				try verifyLeaf(
					leaf, groupID: groupContext.groupID,
					leafIndex: updateSender,
					provider: provider)
				let proposed = view(of: leaf)
				try MLS.GroupEngine.validateLeafPolicy(
					proposed,
					in: .updateProposal(replacedKey: replaced.encryptionKey),
					roster: roster, currentTime: nil, maxTotalLifetime: nil)
				updateChanges.append(
					(leaf: updateSender, old: replaced, new: proposed))

			case .remove(let removed):
				// §12.2: a self-remove must come through someone else's
				// commit; §12.1.3's non-blank rule is re-checked at apply
				// time against the provisional tree (`removeOfNonMember`),
				// but the committer rule is list-level and lives here.
				guard removed != committer else {
					throw MLS.GroupError.removeOfCommitter
				}
				guard tree.leaf(at: removed) != nil else {
					throw MLS.GroupError.removeOfNonMember(
						leaf: removed)
				}
				guard updatedOrRemoved.insert(removed).inserted else {
					throw MLS.GroupError.duplicateProposalForLeaf(
						leaf: removed)
				}
				removedLeavesInList.insert(removed)

			case .preSharedKey(let id):
				// §12.1.4: nonce length equals the suite's KDF.Nh, for *every*
				// psktype (external, resumption, application) — checked via the
				// common `nonce` accessor so a new arm can't silently skip it.
				// Read from the provider -- suite 5 is SHA512 (Nh = 64), which a
				// hand table gets wrong. The reinit/branch usage rejection
				// deliberately stays in `resolvePsk`.
				guard id.nonce.count == provider.hashSize else {
					throw MLS.GroupError.wrongPskNonceLength(
						expected: provider.hashSize, actual: id.nonce.count)
				}
				// §12.2: "Multiple PSK proposals that reference the same
				// PreSharedKeyID."
				guard seenPskIDs.insert(try id.mlsEncoded()).inserted else {
					throw MLS.GroupError.duplicatePreSharedKey
				}

			case .groupContextExtensions:
				guard !seenGroupContextExtensions else {
					throw MLS.GroupError.multipleGroupContextExtensions
				}
				seenGroupContextExtensions = true

			case .appDataUpdate(let update):
				// §4.7's per-component_id list rule is checked once after the loop
				// (`validateProposalList`). The two state-dependent §4.7 clauses
				// (unknown component; removing absent state) and the dictionary
				// mutation are deferred to the app_data_dictionary layer a profile
				// owns; this envelope makes no group-state change. §7.2.1 registers
				// 0x0008 as non-default, so it also feeds the §12.2/§13.2 roster
				// support check below, same as `.custom`.
				appDataUpdates.append(update)

			case .custom:
				// An opaque body the library cannot validate against §12.1 — there
				// is no rule for a type it doesn't know. §12.2's list rule that DOES
				// bind a non-default type — the list is invalid if it "contains a
				// Proposal with a non-default proposal type that is not supported by
				// some members of the group that will process the Commit" (§13.2:
				// such a type "MUST NOT be included in a commit unless the proposal
				// type is supported by all the members") — IS enforced below, over
				// every non-default type the list carries, `.custom` and
				// `.appDataUpdate` alike. The library still doesn't adjudicate the
				// body, only roster-wide support for the type.
				break

			case .reInit:
				// Rejected later in `processing` with its own explicit
				// error (`unsupportedReInit`); list validation has
				// nothing to add.
				break
			case .externalInit:
				// §12.2: a regular commit's proposal list "is invalid if
				// … It contains an ExternalInit proposal", and an invalid
				// list MUST be rejected. This is the §12.2 gate for both
				// construct and process. It is NOT redundant with the
				// confirmation tag: this project derives the new epoch from
				// the ordinary retained `init_secret` -- the §8.3 external
				// initialization step (reached only by §12.4.3.2's external
				// commit path) is not wired, and nothing consumes
				// `kemOutput` -- so a *malicious* committer computes a
				// matching tag exactly as the receiver does and the commit
				// would be accepted. "Dies at the confirmation tag" holds
				// only against an honest committer, who computes the tag.
				//
				// Unconditional because this project processes only regular
				// commits. If external commits are ever supported, this
				// needs the sender's commit type: §12.2's *external* rules
				// require exactly one ExternalInit rather than forbidding it.
				throw MLS.GroupError.externalInitInRegularCommit
			}
		}

		// RFC 9420 §12.2 / §13.2: every non-default proposal type this list
		// carries must be supported by every member that will process the
		// Commit. "Will process" excludes members this commit removes (the
		// §12.2 parenthetical) -- judged against `memberCapabilitiesByLeaf`,
		// the CURRENT leaves captured above, for every remaining member
		// INCLUDING one this commit updates: §12.2 (list validation) is
		// evaluated entirely before §12.3 ("Applying a Proposal List") touches
		// the tree, so at this point an updated member still has its old leaf
		// -- its Update's replacement leaf is not yet, and must not be,
		// consulted. Added members need no exemption logic:
		// `memberCapabilitiesByLeaf` is built from the PRE-commit tree, so a
		// leaf an Add introduces never appears in it. Independent of
		// `required_capabilities` (§12.1.7's sweep further below) — this rule
		// binds whether or not a GroupContextExtensions proposal is present.
		if !nonDefaultProposalTypesUsed.isEmpty {
			for (leafIndex, capabilities) in memberCapabilitiesByLeaf {
				guard !removedLeavesInList.contains(leafIndex) else { continue }
				for type in nonDefaultProposalTypesUsed
				where !capabilities.proposals.contains(type) {
					throw MLS.GroupError.proposalTypeNotSupported(
						type: type, leaf: leafIndex)
				}
			}
		}

		// draft-ietf-mls-extensions-09 §4.7: for a given component_id a proposal
		// list is valid only if it holds a single remove XOR one-or-more updates.
		// Runs on send and receive (both callers), so a committer can't build an
		// invalid list either.
		try MLS.Extensions.AppDataUpdate.validateProposalList(appDataUpdates)

		// §12.1.7: "A GroupContextExtensions proposal is invalid if it
		// includes a required_capabilities extension and some members of
		// the group do not support some of the required capabilities
		// (including those added in the same Commit, and excluding those
		// removed)." The added half is covered above -- every Add's leaf
		// was validated against `groupRequirements`. This is the missing
		// half, over the EXISTING members: without it, one accepted
		// commit puts the group into a state its own join-side
		// `validateLeaves` rejects -- no Welcome from that epoch onward
		// is joinable and no Add can ever be committed again. Updated
		// members are judged by their replacement leaf (validated above),
		// removed members are excluded per the parenthetical.
		if seenGroupContextExtensions, let required = groupRequirements {
			for (leafIndex, capabilities) in memberCapabilitiesByLeaf {
				if updatedOrRemoved.contains(leafIndex) { continue }
				for type in required.extensionTypes
				where
					!MLS.defaultExtensionTypes.contains(type)
					&& !capabilities.extensions.contains(type)
				{
					throw MLS.GroupError.requiredCapabilitiesNotMet
				}
				for type in required.proposalTypes
				where
					!MLS.defaultProposalTypes.contains(type)
					&& !capabilities.proposals.contains(type)
				{
					throw MLS.GroupError.requiredCapabilitiesNotMet
				}
				for type in required.credentialTypes
				where !capabilities.credentials.contains(type) {
					throw MLS.GroupError.requiredCapabilitiesNotMet
				}
			}
		}
		return updateChanges
	}
}
