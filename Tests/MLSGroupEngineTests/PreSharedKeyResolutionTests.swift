import Foundation
import MLSCodec
import MLSCrypto
import MLSKeySchedule
import MLSSecretTree
import MLSTreeKEM
import MLSVocabulary
import SecretBytes
import Testing

@testable import MLSGroupEngine

@Suite("Pre-shared key resolution")
struct PreSharedKeyResolutionTests {
	private typealias Core = MLS.GroupEngine.Core<SyntheticProjection>
	private typealias Kind = MLS.GroupEngine.ProposalKind<
		SyntheticProjection.Leaf, SyntheticProjection.KeyPackage
	>

	private func index(_ value: UInt32) -> MLS.LeafIndex { MLS.LeafIndex(value: value) }

	private func secret(_ tag: UInt8) throws -> SecretBytes {
		try SecretBytes(bytes: Data(repeating: tag, count: 32))
	}

	private func context() -> MLS.GroupContext {
		MLS.GroupContext(
			version: .mls10, cipherSuite: .curve25519Aes128, groupID: syntheticGroupID,
			epoch: 1, treeHash: Data(), confirmedTranscriptHash: Data(), extensions: [])
	}

	private func makeCore(resumptionPsks: [UInt64: SecretBytes] = [:]) throws -> Core {
		let tree = try syntheticTree([syntheticLeaf("a", at: 0), syntheticLeaf("b", at: 1)])
		let epochSecrets = MLS.EpochSecrets(
			restoringInitSecret: try secret(0x01), exporterSecret: try secret(0x02),
			epochAuthenticator: Data(repeating: 0x03, count: 32),
			membershipKey: try secret(0x04))
		let messageSecrets = try MLS.GroupEngine.MessageSecrets(
			groupContext: context(), senderDataSecret: try secret(0x10),
			signatureKeys: [:],
			tree: MLS.SecretTree.ConsumingSecretTree(
				encryptionSecret: Data(repeating: 0x11, count: 32),
				leafCount: try MLS.LeafCount(validating: 2)))
		return Core(
			context: context(), tree: tree,
			memberViews: try syntheticMembers(of: tree),
			interimTranscriptHash: Data(), epoch: epochSecrets,
			resumptionPsks: resumptionPsks, messageSecrets: [1: messageSecrets])
	}

	private func external(_ name: String) -> MLS.PreSharedKeyIdentifier {
		.external(pskID: Data(name.utf8), nonce: Data(repeating: 0x05, count: 32))
	}

	private func resumption(epoch: UInt64) -> MLS.PreSharedKeyIdentifier {
		.resumption(
			MLS.ResumptionPSK(
				usage: .application, groupID: syntheticGroupID, epoch: epoch),
			nonce: Data(repeating: 0x06, count: 32))
	}

	private func input(
		_ proposals: [(proposal: SyntheticProposal, sender: MLS.Sender)],
		path: (
			leaf: SyntheticLeaf,
			nodes: [(
				node: MLS.TreeKEM.PathNode<TagSlot>, publicKey: MLS.HpkePublicKey?
			)]
		)? = nil
	) -> MLS.GroupEngine.CommitInput<SyntheticProjection> {
		MLS.GroupEngine.CommitInput(
			committer: index(0), proposals: proposals, path: path,
			confirmedTranscriptHashInput: Data("psk".utf8),
			confirmationTag: MLS.ConfirmationTag(Data(repeating: 0, count: 32)))
	}

	@Test("a commit that removes every local member validates when its PSK is unavailable")
	func aCommitThatRemovesEveryLocalMemberValidatesWhenItsPSKIsUnavailable() throws {
		let core = try makeCore(resumptionPsks: [1: try secret(0x44)])
		let pathLeaf = syntheticLeaf(
			"a-next", sigKey: "a-next", at: 0, source: .commit(parentHash: Data()))
		let commit = input(
			[
				(.preSharedKey(external("missing")), .member(index(0))),
				(.remove(index(1)), .member(index(0))),
			], path: (leaf: pathLeaf, nodes: []))
		var asked = 0
		let validated = try core.validatedCommit(
			commit, memberships: [MLS.Membership(leafIndex: index(1), secretKeys: [:])],
			psk: { _ in
				asked += 1
				return nil
			}, currentTime: nil, provider: SpyKeyProvider())
		#expect(
			validated.effects.events == [
				.removed(leaf: index(1)),
				.membershipRemoved(leaf: index(1), committer: index(0)),
			])
		#expect(asked == 0)
	}

	@Test("an unusable resumption PSK is reported before any external PSK is asked for")
	func anUnusableResumptionPSKIsReportedBeforeAnyExternalPSKIsAskedFor() throws {
		let core = try makeCore()
		for order in [[true, false], [false, true]] {
			let proposals: [(proposal: SyntheticProposal, sender: MLS.Sender)] =
				order.map {
					isExternal in
					(
						.preSharedKey(
							isExternal
								? external("e")
								: resumption(epoch: 0)),
						.member(index(0))
					)
				}
			var asked = 0
			#expect(throws: MLS.GroupError.unresolvedPreSharedKey) {
				_ = try core.validatedCommit(
					input(proposals),
					memberships: [
						MLS.Membership(leafIndex: index(1), secretKeys: [:])
					],
					psk: { _ in
						asked += 1
						return nil
					}, currentTime: nil, provider: SpyKeyProvider())
			}
			#expect(asked == 0)
		}
	}

	@Test("an unusable resumption PSK is reported before a missing path")
	func anUnusableResumptionPSKIsReportedBeforeAMissingPath() throws {
		let core = try makeCore()
		#expect(throws: MLS.GroupError.unresolvedPreSharedKey) {
			_ = try core.validatedCommit(
				input([
					(.preSharedKey(resumption(epoch: 0)), .member(index(0))),
					(.remove(index(1)), .member(index(0))),
				]),
				memberships: [MLS.Membership(leafIndex: index(0), secretKeys: [:])],
				psk: { _ in nil }, currentTime: nil, provider: SpyKeyProvider())
		}
	}

	@Test("a missing path is reported before any PSK is asked for")
	func aMissingPathIsReportedBeforeAnyPSKIsAskedFor() throws {
		let core = try makeCore()
		var asked = 0
		#expect(throws: MLS.GroupError.pathRequired) {
			_ = try core.validatedCommit(
				input([
					(.preSharedKey(external("e")), .member(index(0))),
					(.remove(index(1)), .member(index(0))),
				]),
				memberships: [MLS.Membership(leafIndex: index(0), secretKeys: [:])],
				psk: { _ in
					asked += 1
					return nil
				}, currentTime: nil, provider: SpyKeyProvider())
		}
		#expect(asked == 0)
	}

	@Test("an invalid path is reported before any PSK is asked for")
	func anInvalidPathIsReportedBeforeAnyPSKIsAskedFor() throws {
		let core = try makeCore()
		let reusing = syntheticLeaf(
			"a", sigKey: "a-next", at: 0, source: .commit(parentHash: Data()))
		var asked = 0
		#expect(throws: MLS.GroupError.updatePathReusesCommitterKey) {
			_ = try core.validatedCommit(
				input(
					[(.preSharedKey(external("e")), .member(index(0)))],
					path: (leaf: reusing, nodes: [])),
				memberships: [MLS.Membership(leafIndex: index(1), secretKeys: [:])],
				psk: { _ in
					asked += 1
					return nil
				}, currentTime: nil, provider: SpyKeyProvider())
		}
		#expect(asked == 0)
	}

	@Test("a path that fails in the merge is reported before any PSK is asked for")
	func aPathThatFailsInTheMergeIsReportedBeforeAnyPSKIsAskedFor() throws {
		let core = try makeCore()
		let duplicating = syntheticLeaf(
			"a-next", at: 0, source: .commit(parentHash: Data()))
		var asked = 0
		#expect(throws: MLS.TreeKEM.TreeError.parentHashMismatch) {
			_ = try core.validatedCommit(
				input(
					[(.preSharedKey(external("e")), .member(index(0)))],
					path: (
						leaf: duplicating,
						nodes: [
							(
								node: MLS.TreeKEM.PathNode(
									encryptionKey: TagSlot(
										Data("n".utf8)),
									encryptedPathSecrets: [nil]),
								publicKey: nil
							)
						]
					)),
				memberships: [MLS.Membership(leafIndex: index(1), secretKeys: [:])],
				psk: { _ in
					asked += 1
					return nil
				}, currentTime: nil, provider: SpyKeyProvider())
		}
		#expect(asked == 0)
	}

	@Test("a ReInit is reported before any PSK is asked for")
	func aReInitIsReportedBeforeAnyPSKIsAskedFor() throws {
		let core = try makeCore()
		var asked = 0
		#expect(throws: MLS.GroupError.unsupportedReInit) {
			_ = try core.validatedCommit(
				input([
					(.preSharedKey(external("e")), .member(index(0))),
					(.reInit, .member(index(0))),
				]),
				memberships: [MLS.Membership(leafIndex: index(1), secretKeys: [:])],
				psk: { _ in
					asked += 1
					return nil
				}, currentTime: nil, provider: SpyKeyProvider())
		}
		#expect(asked == 0)
	}

	@Test("every external PSK is asked for when the first is unavailable")
	func everyExternalPSKIsAskedForWhenTheFirstIsUnavailable() throws {
		let core = try makeCore()
		struct Locked: Error, Equatable {}
		struct Other: Error {}
		var asked: [Data] = []
		#expect(throws: Locked()) {
			_ = try core.resolvedPsks(
				for: [
					.preSharedKey(external("one")),
					.preSharedKey(external("two")),
					.preSharedKey(external("three")),
				] as [Kind],
				external: { id in
					guard case .external(let name, _) = id else { return nil }
					asked.append(name)
					if asked.count == 1 { throw Locked() }
					if asked.count == 2 { throw Other() }
					return nil
				})
		}
		#expect(asked == ["one", "two", "three"].map { Data($0.utf8) })
	}

	@Test("external and resumption PSKs resolve in proposal order")
	func externalAndResumptionPSKsResolveInProposalOrder() throws {
		let core = try makeCore(resumptionPsks: [0: try secret(0x77)])
		let ids = [external("first"), resumption(epoch: 0), external("second")]
		let resolved = try core.resolvedPsks(
			for: ids.map { .preSharedKey($0) } as [Kind],
			external: { id in
				try id == self.external("first")
					? self.secret(0x11) : self.secret(0x22)
			})
		#expect(resolved.map(\.encodedID) == (try ids.map { try $0.mlsEncoded() }))
		#expect(
			resolved.map(\.psk) == [
				try secret(0x11), try secret(0x77), try secret(0x22),
			])
	}
}
