import Foundation
import MLSCodec
import MLSCrypto
import Testing

@testable import MLSProfileRFC9420

// Tests Wall-clock timings, printed as `COST` lines of group operations under
// various conditions.
// Built this script to validate the CoW optimizations and measure
// copy costs relative to, e.g. constant time crypto operations.
//
// Skipped unless MLS_COST_PROBE is set. Needs a release build:
//
//   MLS_COST_PROBE=1 swift test -c release -Xswiftc -enable-testing \
//     -Xswiftc -Xfrontend -Xswiftc -sil-verify-none --filter CostProbe
//
// `-sil-verify-none` works around a SIL verifier failure in the release build
// of MLSCombinerTests on Swift 6.4.
@Suite(
	"Cost probe", .serialized,
	.enabled(if: ProcessInfo.processInfo.environment["MLS_COST_PROBE"] != nil))
struct CostProbe {
	typealias Group = MLS.RFC9420.Group
	typealias Message = MLS.RFC9420.PrivateMessage

	static let provider = SelfInteropTests.provider
	static let payload = Data(repeating: 7, count: 100)

	// MARK: Fixture

	/// A group built by one commit that adds everyone; `groups` holds the
	/// founder at index 0 and whichever other members were asked to join.
	struct Room {
		var members: [SelfInteropTests.Member]
		var groups: [Int: Group]
		var buildMilliseconds: (keyPackages: Double, addAll: Double, join: Double)

		mutating func send(from index: Int, count: Int = 1) throws -> [Message] {
			let signingKey = members[index].signingKey
			return try (0..<count).map { _ in
				try groups[index]!.protect(
					CostProbe.provider, applicationData: CostProbe.payload,
					signingKey: signingKey)
			}
		}
	}

	static func room(size: Int, joining joiners: some Sequence<Int>) throws -> Room {
		let (members, keyPackages) = try milliseconds {
			try (0..<size).map { try SelfInteropTests.member("m\($0)") }
		}
		var founder = try SelfInteropTests.createGroup(members[0])
		let (add, addAll) = try milliseconds {
			try founder.commitAndApply(
				provider,
				proposals: members.dropFirst().map {
					.proposal(.add($0.keyPackage))
				},
				signingKey: members[0].signingKey, randomness: .generate(provider))
		}
		let welcome = try #require(add.welcome)
		var groups = [0: add.group]
		var join = 0.0
		for index in joiners {
			(groups[index], join) = try milliseconds {
				try Group.join(
					provider, welcome: welcome,
					credentials: members[index].joinCredentials,
					psk: { _ in nil })
			}
		}
		return Room(
			members: members, groups: groups,
			buildMilliseconds: (keyPackages, addAll, join))
	}

	// MARK: Timing

	static func milliseconds<T>(_ body: () throws -> T) rethrows -> (T, Double) {
		let clock = ContinuousClock()
		let start = clock.now
		let result = try body()
		let elapsed = (clock.now - start).components
		return (result, Double(elapsed.seconds) * 1e3 + Double(elapsed.attoseconds) / 1e15)
	}

	static func report(_ label: String, milliseconds value: Double) {
		print(String(format: "COST %@: %.3f ms", label, value))
	}

	/// One timed run.
	@discardableResult
	static func once<T>(_ label: String, _ body: () throws -> T) rethrows -> T {
		let (result, elapsed) = try milliseconds(body)
		report(label, milliseconds: elapsed)
		return result
	}

	/// Median and minimum time per call, over `rounds` rounds of `iterations`
	/// calls after a warm-up. `body` must do the same work on every call.
	static func perCall(
		_ label: String, iterations: Int = 2_000, rounds: Int = 7,
		_ body: () throws -> Void
	) rethrows {
		for _ in 0..<min(iterations, 200) { try body() }
		var microseconds: [Double] = []
		for _ in 0..<rounds {
			let (_, elapsed) = try milliseconds {
				for _ in 0..<iterations { try body() }
			}
			microseconds.append(elapsed * 1e3 / Double(iterations))
		}
		microseconds.sort()
		print(
			String(
				format: "COST %@: median %.2f us, min %.2f us", label,
				microseconds[rounds / 2], microseconds[0]))
	}

	// MARK: Receive

	/// Member 0 is the sender under test and member 1 the receiver. Members
	/// `2...sendersSeen` each send once first, so the receiver holds
	/// `sendersSeen` senders' chains; the last member has never sent.
	@Test(arguments: [1, 31, 255])
	func receive(sendersSeen: Int) throws {
		let provider = Self.provider
		let newcomer = sendersSeen + 1
		var room = try Self.room(size: sendersSeen + 2, joining: 1...newcomer)
		var receiver = try #require(room.groups[1])
		for other in 2..<newcomer {
			try receiver.unprotect(provider, message: try room.send(from: other)[0])
		}
		let fromNewcomer = try room.send(from: newcomer)[0]
		// Generations 0...1,002 from member 0; the receiver takes generation 0.
		let stream = try room.send(from: 0, count: 1_003)
		try receiver.unprotect(provider, message: stream[0])

		let tag = "receive, \(sendersSeen) senders seen"
		try Self.perCall("\(tag), first message from a sender", iterations: 500) {
			var copy = receiver
			try copy.unprotect(provider, message: fromNewcomer)
		}
		try Self.perCall("\(tag), in order, open without consuming") {
			var copy = receiver
			_ = try copy.openPrivate(provider, stream[1])
		}
		try Self.perCall("\(tag), in order") {
			var copy = receiver
			try copy.unprotect(provider, message: stream[1])
		}
		do {
			var sole = receiver
			let (_, elapsed) = try Self.milliseconds {
				for message in stream[1...1_000] {
					try sole.unprotect(provider, message: message)
				}
			}
			print(
				String(
					format:
						"COST %@, in order, mutating over 1,000 messages: %.2f us each",
					tag, elapsed))
		}
		try Self.perCall("\(tag), skip 1") {
			var copy = receiver
			try copy.unprotect(provider, message: stream[2])
		}
		try Self.perCall("\(tag), skip 1,000", iterations: 50) {
			var copy = receiver
			try copy.unprotect(provider, message: stream[1_001])
		}

		var oneCached = receiver
		try oneCached.unprotect(provider, message: stream[2])
		try Self.perCall("\(tag), late, 1 key cached") {
			var copy = oneCached
			try copy.unprotect(provider, message: stream[1])
		}

		var halfCached = receiver
		try halfCached.unprotect(provider, message: stream[501])
		try Self.perCall("\(tag), skip 1, 500 keys cached") {
			var copy = halfCached
			try copy.unprotect(provider, message: stream[503])
		}

		var manyCached = receiver
		try manyCached.unprotect(provider, message: stream[1_001])
		try Self.perCall("\(tag), late, 1,000 keys cached, open without consuming") {
			var copy = manyCached
			_ = try copy.openPrivate(provider, stream[500])
		}
		try Self.perCall("\(tag), late, 1,000 keys cached") {
			var copy = manyCached
			try copy.unprotect(provider, message: stream[500])
		}
		try Self.perCall("\(tag), in order, 1,000 keys cached") {
			var copy = manyCached
			try copy.unprotect(provider, message: stream[1_002])
		}
	}

	// MARK: Group size

	/// The tree's parent nodes are blank throughout: every member was added by
	/// one commit and only members 0 and 1 commit afterwards.
	@Test(arguments: [100, 1_000, 10_000])
	func groupSize(_ size: Int) throws {
		let provider = Self.provider
		let tag = "\(size) members"
		var room = try Self.room(size: size, joining: [size - 1, 1])
		Self.report(
			"\(tag), make key packages",
			milliseconds: room.buildMilliseconds.keyPackages)
		Self.report(
			"\(tag), commit adding everyone",
			milliseconds: room.buildMilliseconds.addAll)
		Self.report("\(tag), join", milliseconds: room.buildMilliseconds.join)
		var receiver = try #require(room.groups[1])

		let archive = try Self.once("\(tag), archive") { try receiver.archive() }
		try Self.once("\(tag), restore") { _ = try Group.restore(from: archive, provider) }
		Self.once("\(tag), copy the group and write one field") {
			var copy = receiver
			copy.retention = .init()
		}

		let fromFounder = try room.send(from: 0, count: 2)
		let fromLast = try room.send(from: size - 1)[0]
		let founder = try #require(room.groups[0])
		try Self.perCall("\(tag), send", iterations: 500) {
			var copy = founder
			_ = try copy.protect(
				provider, applicationData: Self.payload,
				signingKey: room.members[0].signingKey)
		}
		try Self.perCall("\(tag), receive, first message from a sender", iterations: 500) {
			var copy = receiver
			try copy.unprotect(provider, message: fromLast)
		}
		try receiver.unprotect(provider, message: fromFounder[0])
		try Self.perCall("\(tag), receive, in order") {
			var copy = receiver
			try copy.unprotect(provider, message: fromFounder[1])
		}
		try Self.perCall(
			"\(tag), receive then archive", iterations: size > 1_000 ? 5 : 50, rounds: 3
		) {
			var copy = receiver
			try copy.unprotect(provider, message: fromFounder[1])
			_ = try copy.archive()
		}

		var committer = founder
		let sent = try Self.once("\(tag), create an empty commit with a path") {
			try committer.commitAndApply(
				provider, proposals: [], signingKey: room.members[0].signingKey,
				randomness: .generate(provider))
		}
		guard case .privateMessage(let commit) = sent.commit else {
			Issue.record("expected a privateMessage-framed commit")
			return
		}
		try Self.once("\(tag), process that commit") {
			try receiver.process(
				provider, privateCommit: commit, proposals: .init(),
				psk: { _ in nil })
		}
	}
}
