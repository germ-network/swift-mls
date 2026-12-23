import Testing

@Suite("Sending handshake messages in place")
struct SendInPlaceTests {
	enum Send: CaseIterable {
		case commit, proposal, update
	}
	enum Failure: CaseIterable {
		case signer, seal
	}

	@Test("private sends in a row use different generations", .disabled("skeleton"))
	func consecutivePrivateSendsUseDifferentGenerations() throws {}

	@Test(
		"a send that throws leaves the group unchanged", .disabled("skeleton"),
		arguments: Send.allCases, Failure.allCases)
	func throwingSendLeavesGroupUnchanged(_ kind: Send, _ failure: Failure) throws {}

	@Test(
		"a public commit or proposal leaves the group unchanged", .disabled("skeleton"),
		arguments: [Send.commit, .proposal])
	func publicSendLeavesGroupUnchanged(_ kind: Send) throws {}

	@Test("a public Update proposal keeps only its new secret key", .disabled("skeleton"))
	func publicUpdateKeepsItsSecret() throws {}
}
