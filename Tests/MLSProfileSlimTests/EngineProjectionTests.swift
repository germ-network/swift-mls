import Foundation
import MLSCodec
import MLSCrypto
import MLSExtensions
import MLSGroupEngine
import MLSProfileSlim
import MLSTreeKEM
import MLSTreeMath
import MLSVocabulary
import Testing

/// MLS.Slim's projection for the shared group engine.
@Suite struct EngineProjectionTests {
	typealias Slim = MLS.Slim
	typealias Projection = Slim.EngineProjection
	static let suite = MLS.CipherSuite(id: 0x0001)
	static let groupID = Data([0x0A])
	static let index = MLS.LeafIndex(value: 1)
	static let placement = Slim.LeafNode.Placement.inGroup(groupID: groupID, leafIndex: index)
	static let customType = MLS.ProposalType(rawValue: 0xF001)

	struct Marker: Error {}

	private func leaf(
		_ signer: Fixture.Signer, source: MLS.LeafNodeSource = .update,
		authentication: Slim.LeafAuthentication = .standard,
		withEncryptionKey: Bool = true
	) throws -> Slim.ResolvedLeafNode {
		var (leaf, objects) = try Fixture.signedLeaf(
			signer, source: source, placement: Self.placement)
		if !withEncryptionKey { objects.hpkePublicKeys = [] }
		return try Slim.ResolvedLeafNode(
			resolving: leaf, from: Fixture.resolver(objects, using: signer.provider),
			using: signer.provider, authentication: authentication)
	}

	/// One of every resolved arm, in declaration order.
	private func everyArm(_ signer: Fixture.Signer) throws -> [Slim.ResolvedProposal] {
		let batch = try Fixture.handBatch(signer)
		let package = try batch.resolved()
		let leaf = try leaf(signer)
		return [
			.add(package), .update(leaf), .remove(Self.index),
			.preSharedKey(
				.external(pskID: Data([1]), nonce: Data(repeating: 2, count: 32))),
			.reInit(
				MLS.ReInitProposal(
					groupID: Data([1]), version: .mls10,
					cipherSuite: signer.suite,
					extensions: [])),
			.externalInit(MLS.ExternalInitProposal(kemOutput: Data([1]))),
			.groupContextExtensions([]),
			.appDataUpdate(
				MLS.Extensions.AppDataUpdate(
					componentID: 0x9000, operation: .remove)),
			.customAdd(Self.customType, package), .customUpdate(Self.customType, leaf),
			.custom(Self.customType, body: Data([0xAB])),
		]
	}

	@Test("Every resolved proposal maps to its engine rule set, custom adds and updates too")
	func kindMapsEveryArm() throws {
		let signer = try Fixture.Signer(Self.suite)
		let arms = try everyArm(signer)
		var seen: [String] = []
		for arm in arms {
			switch (arm, Projection.kind(of: arm)) {
			case (.add(let package), .add(let mapped, let leaf)),
				(.customAdd(_, let package), .add(let mapped, let leaf)):
				#expect(mapped.keyPackage == package.keyPackage)
				#expect(leaf.leafNode == package.leaf.leafNode)
				seen.append("add")
			case (.update(let leaf), .update(let mapped)),
				(.customUpdate(_, let leaf), .update(let mapped)):
				#expect(mapped.leafNode == leaf.leafNode)
				seen.append("update")
			case (.remove(let removed), .remove(let mapped)):
				#expect(mapped == removed)
				seen.append("remove")
			case (.preSharedKey(let id), .preSharedKey(let mapped)):
				#expect(mapped == id)
				seen.append("psk")
			case (.reInit, .reInit): seen.append("reInit")
			case (.externalInit, .externalInit): seen.append("externalInit")
			case (
				.groupContextExtensions(let extensions),
				.groupContextExtensions(let mapped)
			):
				#expect(mapped == extensions)
				seen.append("gce")
			case (.appDataUpdate(let update), .appDataUpdate(let mapped)):
				#expect(mapped == update)
				seen.append("appData")
			case (.custom(_, let body), .custom(let mapped)):
				#expect(mapped == body)
				seen.append("custom")
			default: Issue.record("\(arm) mapped to the wrong rule set")
			}
		}
		#expect(
			seen == [
				"add", "update", "remove", "psk", "reInit", "externalInit", "gce",
				"appData",
				"add", "update", "custom",
			])
	}

	@Test("A proposal's type is its wire type, custom types included")
	func proposalTypeIsTheWireType() throws {
		let signer = try Fixture.Signer(Self.suite)
		let arms = try everyArm(signer)
		let expected: [MLS.ProposalType] = [
			.init(.add), .init(.update), .init(.remove), .init(.preSharedKey),
			.init(.reInit),
			.init(.externalInit), .init(.groupContextExtensions), .init(.appDataUpdate),
			Self.customType, Self.customType, Self.customType,
		]
		#expect(arms.map(Projection.proposalType(of:)) == expected)

		// The default arms agree with the wire proposal they resolve from.
		let batch = try Fixture.handBatch(signer)
		let (wireLeaf, objects) = try Fixture.signedLeaf(signer, placement: Self.placement)
		let resolver = try Fixture.resolver(batch.carrier, objects, using: signer.provider)
		let wire: [Slim.Proposal] = [
			.add(batch.keyPackages[0]), .update(wireLeaf), .remove(Self.index),
			.groupContextExtensions([]),
			.appDataUpdate(
				MLS.Extensions.AppDataUpdate(
					componentID: 0x9000, operation: .remove)),
		]
		for proposal in wire {
			let resolved = try Slim.ResolvedProposal(
				resolving: proposal, from: resolver, using: signer.provider)
			#expect(Projection.proposalType(of: resolved) == proposal.proposalType)
		}
	}

	@Test("A stored record is the slim leaf encoding with its key reference and parent hash")
	func storageRecordIsTheSlimEncoding() throws {
		let signer = try Fixture.Signer(Self.suite)
		let sources: [MLS.LeafNodeSource] = [
			.update, .commit(parentHash: Data([0x0F, 0x0E])),
		]
		for source in sources {
			// The record holds the key's reference, so a key never supplied is fine.
			let stored = try leaf(signer, source: source, withEncryptionKey: false)
			let (record, _) = try Projection.storage(for: stored)
			#expect(record.encryptionKey == stored.leafNode.encryptionKeyRef)
			#expect(record.encoded == (try stored.leafNode.mlsEncoded()))
			if case .commit(let parentHash) = source {
				#expect(record.parentHash == parentHash)
			} else {
				#expect(record.parentHash == nil)
			}
		}
		let batch = try Fixture.handBatch(signer)
		let (record, _) = try Projection.storage(for: batch.resolved().leaf)
		#expect(record.parentHash == nil)
		#expect(record.encoded == (try batch.keyPackages[0].leafNode.mlsEncoded()))
	}

	@Test("A stored leaf's view is its resolved view")
	func storageViewIsTheResolvedView() throws {
		let signer = try Fixture.Signer(Self.suite)
		let stored = try leaf(signer, source: .commit(parentHash: Data([0x0F])))
		let (_, view) = try Projection.storage(for: stored)
		#expect(view == stored.view)
		#expect(Projection.view(of: stored) == stored.view)
		#expect(view.credential == signer.credential)
		#expect(view.signatureKey == signer.publicKey)
		#expect(view.source == stored.leafNode.source)
		#expect(view.extensions == stored.leafNode.extensions)
	}

	@Test("verifyLeaf is the leaf's group check: overrides apply to update and commit only")
	func verifyLeafDelegatesToLeafVerification() throws {
		let signer = try Fixture.Signer(Self.suite)
		let provider = signer.provider
		for source in [MLS.LeafNodeSource.update, .commit(parentHash: Data([0x0F]))] {
			let valid = try leaf(signer, source: source)
			try Projection.verifyLeaf(
				valid, groupID: Self.groupID, leafIndex: Self.index,
				provider: provider)
			expectSignatureFailure {
				try Projection.verifyLeaf(
					valid, groupID: Self.groupID,
					leafIndex: MLS.LeafIndex(value: 2),
					provider: provider)
			}
			let rejecting = try leaf(
				signer, source: source,
				authentication: Slim.LeafAuthentication { _, _, _ in throw Marker()
				})
			#expect(throws: Marker.self) {
				try Projection.verifyLeaf(
					rejecting, groupID: Self.groupID, leafIndex: Self.index,
					provider: provider)
			}
		}

		// A key_package leaf is checked by its batch signature, override or not.
		let batch = try Fixture.handBatch(signer)
		let keyPackageLeaf = try Slim.ResolvedLeafNode(
			resolving: batch.keyPackages[0].leafNode, from: batch.resolver(),
			using: provider,
			authentication: Slim.LeafAuthentication { _, _, _ in throw Marker() })
		try Projection.verifyLeaf(
			keyPackageLeaf, groupID: Self.groupID, leafIndex: Self.index,
			provider: provider)
		let forged = try Fixture.handBatch(signer, signingWith: Fixture.Signer(Self.suite))
		expectSignatureFailure {
			try Projection.verifyLeaf(
				try forged.resolved().leaf, groupID: Self.groupID,
				leafIndex: Self.index,
				provider: provider)
		}
	}

	@Test("A leaf's encryption key is its resolved HPKE key, or nil")
	func encryptionKeyIsResolvedKeyOrNil() throws {
		let signer = try Fixture.Signer(Self.suite)
		let with = try leaf(signer)
		#expect(Projection.encryptionKey(of: with) == with.encryptionKey)
		#expect(Projection.encryptionKey(of: with) != nil)
		#expect(
			Projection.encryptionKey(of: try leaf(signer, withEncryptionKey: false))
				== nil)
	}

	@Test("validateKeyPackage runs -01 §7.3 processing")
	func validateKeyPackageRunsSlimProcessing() throws {
		let signer = try Fixture.Signer(Self.suite)
		let provider = signer.provider
		let context = MLS.GroupContext(
			version: .mls10, cipherSuite: Self.suite, groupID: Self.groupID, epoch: 1,
			treeHash: Data(), confirmedTranscriptHash: Data(), extensions: [])
		let roster = MLS.GroupEngine.LeafPolicyRoster(
			groupRequirements: nil, memberCredentialTypes: [.init(.basic)],
			memberCapabilities: [Fixture.capabilities(Self.suite)])
		func validate(
			_ batch: Fixture.HandBatch, group: MLS.GroupContext? = nil,
			time: UInt64? = nil, roster other: MLS.GroupEngine.LeafPolicyRoster? = nil
		) throws {
			try Projection.validateKeyPackage(
				try batch.resolved(), groupContext: group ?? context,
				roster: other ?? roster,
				currentTime: time, provider: provider)
		}

		var timed = try Fixture.entry(signer)
		timed.lifetime = MLS.Lifetime(notBefore: 100, notAfter: 200)
		let valid = try Fixture.handBatch(signer, entries: [timed])
		try validate(valid)
		try validate(valid, time: 150)
		#expect(throws: MLS.GroupError.leafNodeLifetimeOutOfRange) {
			try validate(valid, time: 300)
		}
		#expect(throws: MLS.GroupError.memberCredentialUnsupportedByLeaf) {
			try validate(
				valid,
				roster: MLS.GroupEngine.LeafPolicyRoster(
					groupRequirements: nil,
					memberCredentialTypes: [.init(.x509)],
					memberCapabilities: [Fixture.capabilities(Self.suite)]))
		}
		var otherSuite = context
		otherSuite.cipherSuite = .init(id: 0x0003)
		#expect(throws: MLS.GroupError.cipherSuiteMismatch) {
			try validate(valid, group: otherSuite)
		}
		let forged = try Fixture.handBatch(signer, signingWith: Fixture.Signer(Self.suite))
		expectSignatureFailure { try validate(forged) }
	}
}
