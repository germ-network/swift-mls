import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileRFC9420

extension MLS.Combiner.CombinerGroup {
	/// draft §6 joiner verification for a full pair (both halves at their join epoch):
	/// each half carries an `APQInfo`; the identity fields (group ids, mode, suites)
	/// agree across halves; the halves are distinct sessions; each names the group
	/// and cipher suite it actually rides in; and each epoch field matches the
	/// observed epoch. Suite *validity* is not judged (a downstream, Germ-suite
	/// concern) — only that the stated suites are the real, distinct ones.
	public func verifyPair() throws {
		guard
			let classicalInfo = try MLS.Combiner.APQInfo.read(
				fromExtensionsOf: classical.context,
				type: codepoints.apqInfoExtensionType),
			let pqInfo = try MLS.Combiner.APQInfo.read(
				fromExtensionsOf: pq.context, type: codepoints.apqInfoExtensionType)
		else {
			throw MLS.Combiner.Error.apqInfoMismatch
		}
		try MLS.Combiner.CombinerGroup.checkAPQInfoConsistent(
			classicalInfo: classicalInfo, pqInfo: pqInfo,
			classicalObserved: (
				groupID: classical.context.groupID, epoch: classical.context.epoch,
				cipherSuite: classical.context.cipherSuite
			),
			pqObserved: (
				groupID: pq.context.groupID, epoch: pq.context.epoch,
				cipherSuite: pq.context.cipherSuite
			))
	}

	/// The pure half of `verifyPair`: identity-fields agreement across the two decoded
	/// `APQInfo` copies, the halves being distinct sessions, each copy naming the
	/// group and cipher suite it actually rides in, and each epoch field matching the
	/// half's observed epoch — split one clause per guard so a single-field mismatch
	/// (e.g. a stale `pqEpoch`) is independently testable.
	///
	/// The suite-truthfulness clauses are this module's enforcement of
	/// draft-ietf-mls-combiner-02, not of a quoted MUST: §8.1 says the choice of
	/// primitives "must be explicitly stated by the CipherSuite objects within
	/// APQInfo", and §4.2.1 requires the `APQInfo` indicating "the GroupID and
	/// ciphersuites of the two sessions" in the Welcome "in order to validate joining
	/// the combined sessions". An `APQInfo` stating suites the groups do not run
	/// states nothing true.
	///
	/// `observed` is `(groupID, epoch, cipherSuite)` read off each half's live
	/// `GroupContext`, so the check itself takes no `Group` and is exercisable
	/// against hand-built values.
	static func checkAPQInfoConsistent(
		classicalInfo: MLS.Combiner.APQInfo,
		pqInfo: MLS.Combiner.APQInfo,
		classicalObserved: (groupID: Data, epoch: UInt64, cipherSuite: MLS.CipherSuite),
		pqObserved: (groupID: Data, epoch: UInt64, cipherSuite: MLS.CipherSuite)
	) throws {
		guard classicalInfo.identityFieldsMatch(pqInfo) else {
			throw MLS.Combiner.Error.apqInfoMismatch
		}
		guard classicalInfo.namesDistinctHalves else {
			throw MLS.Combiner.Error.halvesNotDistinct
		}
		guard classicalInfo.tSessionGroupID == classicalObserved.groupID,
			classicalInfo.pqSessionGroupID == pqObserved.groupID
		else {
			throw MLS.Combiner.Error.apqInfoMismatch
		}
		guard classicalInfo.tCipherSuite == classicalObserved.cipherSuite else {
			throw MLS.Combiner.Error.apqInfoMismatch
		}
		guard classicalInfo.pqCipherSuite == pqObserved.cipherSuite else {
			throw MLS.Combiner.Error.apqInfoMismatch
		}
		guard classicalInfo.tEpoch == classicalObserved.epoch else {
			throw MLS.Combiner.Error.apqInfoMismatch
		}
		guard pqInfo.pqEpoch == pqObserved.epoch else {
			throw MLS.Combiner.Error.apqInfoMismatch
		}
		guard classicalInfo.pqEpoch == pqObserved.epoch else {
			throw MLS.Combiner.Error.apqInfoMismatch
		}
	}

	/// draft §4.2.1: both halves' member sets — each member's Basic-credential
	/// identifier — must be equal. Deliberately no roster-*size* constraint: the
	/// `== 2` two-party restriction is downstream policy, not the draft's consistency
	/// requirement, which is about equality of the two sessions' membership. Takes
	/// credentials rather than roster entries so `establish` can check the members
	/// it is about to create (from its `HalfCreation`s) and `join` the members its
	/// Welcomes present.
	static func checkMembershipConsistent(
		_ a: [MLS.RFC9420.Credential], _ b: [MLS.RFC9420.Credential]
	) throws {
		func basicIdentifiers(_ credentials: [MLS.RFC9420.Credential]) throws -> [Data] {
			try credentials.map { credential in
				guard case .basic(let identity) = credential
				else {
					throw MLS.Combiner.Error.membershipInconsistent
				}
				return identity
			}
			.sorted { $0.lexicographicallyPrecedes($1) }
		}
		guard try basicIdentifiers(a) == basicIdentifiers(b) else {
			throw MLS.Combiner.Error.membershipInconsistent
		}
	}
}
