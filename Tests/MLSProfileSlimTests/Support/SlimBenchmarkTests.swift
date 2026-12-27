import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileSlim
import Testing

/// The `MLS.Slim` rows of `spec/benchmarks.md`, in the RFC 9420 baseline's
/// scenario (suite 1, basic credentials, a 2-member group, an empty
/// full-path commit as one rotation). Every leaf's capabilities list
/// `slim_mls` (group creation requires it) and `app_data_dictionary`
/// (`KeyPackage.makeBatch` adds it), 4 bytes over the baseline's. Sizes are exact: drift is a failure here first and a
/// conscious edit to both files second. A message's references and the
/// carrier holding the objects they name are measured apart, because the
/// delivery service decides which carrier objects a recipient needs.
@Suite("MLS.Slim wire-size and signature-count rows (suite 1)")
struct SlimBenchmarkTests {
	struct Size: Equatable, CustomStringConvertible {
		var message: Int
		var carrier: Int
		var description: String { "\(message) + \(carrier)" }
	}

	struct Measured {
		var keyPackage: Size
		var addCommit: Size
		var welcome: Size
		var rotation: Size
		var rotationSignatures: [Int]
	}

	static func measure() throws -> Measured {
		let alice = try Fixture.member(identity: "alice")
		let bob = try Fixture.member(identity: "bob")
		let add = try Fixture.commit(
			try alice.create(), alice, proposals: [Fixture.add(bob)],
			carrier: bob.carrier)
		let rotation = try Fixture.commit(add.after, alice)
		let welcome = try #require(add.sentWelcome)
		#expect(welcome.groupInfo == nil)

		func size(_ message: MLS.Slim.Message, _ carrier: MLS.Slim.LargeObjectCarrier)
			throws -> Size
		{
			Size(
				message: try message.mlsEncoded().count,
				carrier: try carrier.mlsEncoded().count)
		}
		return Measured(
			keyPackage: try size(.keyPackage(bob.keyPackage), bob.carrier),
			addCommit: try size(add.message, add.carrier),
			welcome: try size(.welcome(welcome.message), welcome.carrier),
			rotation: try size(rotation.message, rotation.carrier),
			rotationSignatures: rotation.carrier.signatures.map(\.data.count))
	}

	@Test("Message and carrier sizes match spec/benchmarks.md")
	func messageSizes() throws {
		let measured = try Self.measure()
		#expect(measured.keyPackage == Size(message: 256, carrier: 178))
		#expect(measured.addCommit == Size(message: 641, carrier: 418))
		#expect(measured.welcome == Size(message: 858, carrier: 5))
		#expect(measured.rotation == Size(message: 419, carrier: 329))
	}

	/// Byte lengths, not presence flags. Every commit carries a framing
	/// signature (the declared deviation from -01 §9.2), so a rotation
	/// carries the framing signature and its path leaf's signature, as in
	/// RFC 9420.
	@Test("One rotation carries two 64-byte signatures")
	func rotationSignatures() throws {
		#expect(try Self.measure().rotationSignatures == [64, 64])
	}
}
