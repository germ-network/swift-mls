import Foundation
import MLSCodec
import MLSCrypto
import MLSKeySchedule
import MLSVocabulary
import SecretBytes

extension MLS.Slim {
	/// How a commit presents its Welcome's GroupInfo and names its recipients
	/// (-01 §8.1–§8.3). A `leaf_node_index` recipient exists only beside a
	/// GroupInfo in the clear (-01 §8.2), so the encrypted form has none.
	public enum WelcomePresentation: Sendable, Hashable {
		/// How each new member's `SlimEncryptedGroupSecrets` names it.
		public enum RecipientIdentifier: Sendable, Hashable {
			/// `slim_key_package_ref`, encrypted to the KeyPackage's init key.
			case keyPackageRef
			/// `leaf_node_index`, encrypted to the new leaf's HPKE encryption
			/// key: this package's reading, not the draft's (-01 §8.2 names
			/// no key).
			case leafNodeIndex
		}

		/// `WelcomeGroupInfo.encrypted`: sealed under the welcome key, with
		/// an inline signature; recipients by KeyPackageRef.
		case encrypted
		/// `WelcomeGroupInfo.plaintext`: a `signature_ref` GroupInfo whose
		/// signature goes in ``SentWelcome/carrier``.
		case plaintext(RecipientIdentifier)
		/// `group_info` absent, for the DS to populate with
		/// ``SentWelcome/groupInfo`` before delivery (-01 §8.1).
		case omitted(RecipientIdentifier)
	}

	/// The Welcome a commit emits for the members it adds.
	public struct SentWelcome: Sendable, Equatable {
		public let message: Welcome
		/// The GroupInfo the DS must place in `message` as a plaintext
		/// `WelcomeGroupInfo`, byte-for-byte (-01 §8.1). Present only for
		/// ``WelcomePresentation/omitted(_:)``.
		public let groupInfo: GroupInfo?
		/// The GroupInfo's signature for ``WelcomePresentation/plaintext(_:)``
		/// and ``WelcomePresentation/omitted(_:)``; empty for
		/// ``WelcomePresentation/encrypted``. The DS also
		/// supplies the new tree's objects: ``Group/treeObjects()`` of the
		/// committer's group once the commit applies.
		public let carrier: LargeObjectCarrier
	}
}
