import MLSCodec
import MLSFraming
import MLSProfileSlim
import MLSVocabulary
import Testing

@Suite("draft-robert-mls-slim-01 code points (§8.2, §16)")
struct Draft01ConstantsTests {
	typealias Draft01 = MLS.Slim.Draft01

	@Test("the five slim wire formats are 0x0007-0x000B in Table 4 order")
	func wireFormatsMatchTable4() {
		#expect(
			[
				Draft01.WireFormat.welcome, Draft01.WireFormat.keyPackage,
				Draft01.WireFormat.groupInfo, Draft01.WireFormat.publicMessage,
				Draft01.WireFormat.privateMessage,
			].map(\.id) == [0x0007, 0x0008, 0x0009, 0x000A, 0x000B])
	}

	@Test("slim_mls, slim_ratchet_tree and slim_external_pub are 0x000C-0x000E")
	func extensionTypesMatchTable3() {
		#expect(
			[
				Draft01.ExtensionType.slimMLS,
				Draft01.ExtensionType.slimRatchetTree,
				Draft01.ExtensionType.slimExternalPub,
			].map(\.rawValue) == [0x000C, 0x000D, 0x000E])
	}

	@Test("key-package-ref is recipient type 1 and leaf-node-index is 2")
	func recipientIdentifierTypesMatchSection8_2() {
		#expect(Draft01.RecipientIdentifierType.keyPackageRef.id == 1)
		#expect(Draft01.RecipientIdentifierType.leafNodeIndex.id == 2)
	}
}
