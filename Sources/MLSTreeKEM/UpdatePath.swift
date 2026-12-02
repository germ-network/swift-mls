import Foundation
import MLSCodec
import MLSCrypto
import MLSTreeMath
import SecretBytes

extension MLS.TreeKEM {
	/// This component's own name for RFC 9420's `UpdatePathNode` — the
	/// profile maps 1:1 to/from its own wire type. Living here rather than
	/// in the profile keeps encap's actual encryption step (which produces
	/// exactly this shape) inside `MLSTreeKEM`, with no wire-format
	/// dependency either direction.
	package struct PathNode<Slot: NodeKeySlot>: Sendable, Equatable {
		package var encryptionKey: Slot
		/// One entry per copath-resolution position, as on the wire; nil
		/// where the ciphertext was not delivered. Decap needs only the one
		/// it decrypts.
		package var encryptedPathSecrets: [MLS.HpkeCiphertext?]

		package init(
			encryptionKey: Slot, encryptedPathSecrets: [MLS.HpkeCiphertext?]
		) {
			self.encryptionKey = encryptionKey
			self.encryptedPathSecrets = encryptedPathSecrets
		}
	}

	/// Everything `finishCommitPath` needs, carried from `beginCommitPath`.
	/// Opaque to callers — the two functions are a matched pair; nothing
	/// else should construct or inspect this.
	public struct CommitPathStage: Sendable {
		fileprivate let path: [(path: UInt32, sibling: UInt32)]
		fileprivate let filtered: [Bool]
		/// The seed `beginCommitPath` was called with — needed as the
		/// "root path secret" fallback when every direct-path entry was
		/// filtered (empty copath resolution everywhere), since then the
		/// chain never advances past it at all.
		fileprivate let firstPathSecret: SecretBytes
		/// One entry per *unfiltered* direct-path position, leaf-to-root
		/// order — no entry for the committer's own leaf, since its HPKE
		/// key comes from the profile signing a fresh `LeafNode` (step 3
		/// of encap), not from this component.
		fileprivate let unfilteredPathSecrets: [SecretBytes]
		/// The committer's own private half of every unfiltered
		/// direct-path node's fresh key pair — index `i` corresponds to
		/// `unfilteredPathSecrets[i]` (and, after `finishCommitPath`, to
		/// `pathNodes[i]`), the same *unfiltered*-entries-only indexing
		/// used everywhere else in this pair of functions. Not consumed by
		/// `finishCommitPath` — it derives public keys itself from the
		/// path secrets it already has — but the caller (the profile)
		/// needs these to populate the committer's own private tree state
		/// after the commit lands, since `beginCommitPath` only ever wrote
		/// the *public* keys into the tree.
		public let nodeSecretKeys: [MLS.HpkeSecretKey]
		package let nodePublicKeys: [MLS.HpkePublicKey]
		/// The committer's own new leaf's `parent_hash` — install this on
		/// the `LeafNode` being signed (encap step 3) before computing the
		/// tree hash for `GroupContext` (step 4).
		public let leafParentHash: Data

		/// The path secret at node index `node`, or nil if `node` is not
		/// an unfiltered direct-path position of this stage. The one
		/// deliberate window into the otherwise-opaque stage: RFC 9420
		/// §12.4.3.1 makes the committer send *the path secret at the
		/// least common ancestor* to each newly added member inside
		/// `GroupSecrets`, and nothing else can recover it — a node
		/// secret key is one-way from its path secret, and the derivation
		/// chain is this component's own.
		public func pathSecret(atNode node: UInt32) -> SecretBytes? {
			var unfilteredIndex = 0
			for (step, isFiltered) in zip(path, filtered) where !isFiltered {
				if step.path == node {
					return unfilteredPathSecrets[unfilteredIndex]
				}
				unfilteredIndex += 1
			}
			return nil
		}
	}
}

extension MLS.TreeKEM.RatchetTree {
	/// Encap, steps 1-2: blank every node on the sender's direct path
	/// (RFC 9420 §7.5), derive fresh path secrets and node key pairs for
	/// every *unfiltered* direct-path entry, install the new public keys
	/// into the tree (with empty `unmergedLeaves`), and compute the
	/// committer's leaf's new `parent_hash` — which also installs every ancestor's own
	/// `parent_hash` field along the way (`parentHashForLeaf`'s own doc
	/// comment). Steps 3-4 (sign the new `LeafNode`, compute the tree hash
	/// for `GroupContext`) are the profile's job, done between this call
	/// and `finishCommitPath`.
	///
	/// `firstPathSecret` is caller-supplied, not generated here: this
	/// component has no randomness source of its own
	/// (`MLS.CipherSuiteProvider` doesn't expose one), and taking it as a
	/// parameter keeps encap fully deterministic and testable — the
	/// caller owns randomness, matching how `MLSFraming`'s `ReuseGuard`
	/// takes bytes rather than generating them.
	package mutating func beginCommitPath(
		sender: MLS.LeafIndex, firstPathSecret: SecretBytes,
		_ provider: any MLS.CipherSuiteProvider
	) throws -> MLS.TreeKEM.CommitPathStage {
		let path = MLS.TreeMath.directPath(from: 2 * sender.value, leafCount: leafCount)
		let filtered = try filteredDirectPath(from: sender)

		try blankDirectPath(of: sender)

		var secret = firstPathSecret
		var pathSecrets: [SecretBytes] = []
		var secretKeys: [MLS.HpkeSecretKey] = []
		var publicKeys: [MLS.HpkePublicKey] = []

		for (step, isFiltered) in zip(path, filtered) where !isFiltered {
			pathSecrets.append(secret)
			let (secretKey, publicKey) = try MLS.TreeKEM.nodeKeyPair(
				provider, pathSecret: secret)
			secretKeys.append(secretKey)
			publicKeys.append(publicKey)
			try setParent(
				step.path,
				to: .init(
					encryptionKey: try Slot.commitment(to: publicKey, provider),
					parentHash: Data(),
					unmergedLeaves: []))
			secret = try MLS.TreeKEM.nextPathSecret(provider, from: secret)
		}

		let leafParentHash = try parentHashForLeaf(sender, provider)

		return MLS.TreeKEM.CommitPathStage(
			path: path, filtered: filtered, firstPathSecret: firstPathSecret,
			unfilteredPathSecrets: pathSecrets, nodeSecretKeys: secretKeys,
			nodePublicKeys: publicKeys, leafParentHash: leafParentHash)
	}

	/// Encap step 5: encrypt each unfiltered path secret to every member
	/// of its copath resolution, and derive `commit_secret` one step past
	/// the last path secret in the chain. RFC 9420 §7.6:
	/// `EncryptWithLabel(node_public_key, "UpdatePathNode", group_context,
	/// path_secret)`, where "the resolution of the corresponding copath
	/// node MUST exclude all new leaf nodes added as part of the current
	/// Commit" — a brand-new member has no key the committer's path could
	/// have been encrypted under yet.
	///
	/// `groupContext` must already reflect this commit's new tree hash —
	/// the profile computes that between `beginCommitPath` and this call
	/// (encap step 4) and encodes the `GroupContext` used here as
	/// `EncryptWithLabel`'s context.
	///
	/// The tree holds slots, which may be commitments rather than keys, so
	/// `keyFor` supplies the HPKE public key for each recipient from the
	/// caller's own store. A candidate is used only if the commitment to it
	/// equals the recipient's slot. If any recipient has no verified key,
	/// nothing is sealed and `TreeError.unresolvedEncryptionKeys` lists all
	/// of them: resolve those keys (dropping any cached candidate first)
	/// and call again.
	package func finishCommitPath(
		_ stage: MLS.TreeKEM.CommitPathStage, groupContext: Data,
		excluding: Set<MLS.LeafIndex>,
		keyFor: (_ node: UInt32, _ slot: Slot) -> MLS.HpkePublicKey?,
		_ provider: any MLS.CipherSuiteProvider
	) throws -> (pathNodes: [MLS.TreeKEM.PathNode<Slot>], commitSecret: SecretBytes) {
		let excludedNodeIndices = Set(excluding.map { 2 * $0.value })
		var levels: [(recipients: [MLS.HpkePublicKey], slot: Slot)] = []
		var unresolved: [UInt32] = []

		for (step, isFiltered) in zip(stage.path, stage.filtered) where !isFiltered {
			// `beginCommitPath` already installed this node's slot into the
			// tree via `setParent`.
			guard let slot = parent(at: step.path)?.encryptionKey else {
				throw MLS.TreeKEM.TreeError.notAMember
			}
			var keys: [MLS.HpkePublicKey] = []
			for node in resolution(of: step.sibling)
			where !excludedNodeIndices.contains(node) {
				let recipientSlot = try slotOf(node)
				if let key = keyFor(node, recipientSlot),
					try Slot.commitment(to: key, provider) == recipientSlot
				{
					keys.append(key)
				} else {
					unresolved.append(node)
				}
			}
			levels.append((keys, slot))
		}
		guard unresolved.isEmpty else {
			throw MLS.TreeKEM.TreeError.unresolvedEncryptionKeys(
				nodes: unresolved.sorted())
		}

		var pathNodes: [MLS.TreeKEM.PathNode<Slot>] = []
		for (pathSecret, level) in zip(stage.unfilteredPathSecrets, levels) {
			// Custody exit: the path secret is HPKE-sealed to the wire here,
			// so it is copied out of zeroizing storage into the plaintext
			// every recipient's seal needs — once per path secret, not once
			// per recipient.
			let plaintext = pathSecret.withUnsafeBytes { Data($0) }
			let ciphertexts = try level.recipients.map { key -> MLS.HpkeCiphertext in
				let (enc, ciphertext) = try MLS.encryptWithLabel(
					provider, publicKey: key, label: "UpdatePathNode",
					context: groupContext, plaintext: plaintext)
				return MLS.HpkeCiphertext(kemOutput: enc, ciphertext: ciphertext)
			}
			pathNodes.append(
				.init(encryptionKey: level.slot, encryptedPathSecrets: ciphertexts))
		}

		// One step past the last path secret actually used. When every
		// direct-path entry was filtered, none was used at all -- the
		// chain never advanced past `firstPathSecret` itself, so *that* is
		// the commit secret, not one derivation past it (mirrors mls-rs's
		// `PathSecretGenerator`: its first `next_secret()` call, wherever
		// it lands, returns the seed unadvanced).
		let commitSecret: SecretBytes
		if let lastUsed = stage.unfilteredPathSecrets.last {
			commitSecret = try MLS.TreeKEM.commitSecret(
				provider, rootPathSecret: lastUsed)
		} else {
			commitSecret = stage.firstPathSecret
		}
		return (pathNodes, commitSecret)
	}

	private func slotOf(_ nodeIndex: UInt32) throws -> Slot {
		if MLS.TreeMath.isLeaf(nodeIndex) {
			guard let record = leaf(at: .init(value: nodeIndex / 2)) else {
				throw MLS.TreeKEM.TreeError.notAMember
			}
			return record.encryptionKey
		}
		guard let parentNode = parent(at: nodeIndex) else {
			throw MLS.TreeKEM.TreeError.notAMember
		}
		return parentNode.encryptionKey
	}
}
