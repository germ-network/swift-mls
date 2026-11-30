import Foundation
import MLSCodec
import Testing

@testable import MLSExtensions

/// draft-ietf-mls-extensions-09 §4.6's `AppDataDictionary`: entries sorted by
/// `component_id`, at most one per id, at either ComponentID width.
@Suite("AppDataDictionary (draft-ietf-mls-extensions-09 §4.6)")
struct AppDataDictionaryTests {
	typealias AppDataDictionary = MLS.Extensions.AppDataDictionary

	private func encoded(
		_ dictionary: AppDataDictionary, width: MLS.Extensions.ComponentIDWireWidth
	) throws -> [UInt8] {
		var writer = MLS.Writer()
		try dictionary.encode(to: &writer, componentIDWidth: width)
		return writer.bytes
	}

	private func decoded(
		_ bytes: [UInt8], width: MLS.Extensions.ComponentIDWireWidth
	) throws -> AppDataDictionary {
		var reader = MLS.Reader(bytes)
		let dictionary = try AppDataDictionary(from: &reader, componentIDWidth: width)
		try reader.finish()
		return dictionary
	}

	@Test("extension type is 0x0006 (§7.2.1)")
	func extensionTypeConstant() {
		#expect(AppDataDictionary.extensionType == 0x0006)
	}

	@Test(
		"uint16 entries encode ascending: component_data<V> of id ‖ opaque<V>",
		.disabled("pending implementation"))
	func uint16AscendingBytes() throws {
		let dictionary = AppDataDictionary([0x0102: Data([0xBB]), 0x0001: Data([0xAA])])
		let expected: [UInt8] = [0x08, 0x00, 0x01, 0x01, 0xAA, 0x01, 0x02, 0x01, 0xBB]
		#expect(try encoded(dictionary, width: .uint16) == expected)
		#expect(try decoded(expected, width: .uint16) == dictionary)
	}

	@Test("uint32 width encodes four-byte ids", .disabled("pending implementation"))
	func uint32Bytes() throws {
		let dictionary = AppDataDictionary([0x0001: Data()])
		let expected: [UInt8] = [0x05, 0x00, 0x00, 0x00, 0x01, 0x00]
		#expect(try encoded(dictionary, width: .uint32) == expected)
		#expect(try decoded(expected, width: .uint32) == dictionary)
	}

	@Test("empty dictionary is an empty vector", .disabled("pending implementation"))
	func emptyBytes() throws {
		#expect(try encoded(AppDataDictionary(), width: .uint16) == [0x00])
	}

	@Test(
		"MLSCodable follows the ambient ComponentID width",
		.disabled("pending implementation"))
	func ambientWidth() throws {
		let dictionary = AppDataDictionary([0x0001: Data()])
		let uint32: [UInt8] = [0x05, 0x00, 0x00, 0x00, 0x01, 0x00]
		try MLS.Extensions.ComponentID.$componentIDWireWidth.withValue(.uint32) {
			() throws in
			#expect(try dictionary.mlsEncoded() == Data(uint32))
			#expect(try AppDataDictionary(mlsEncoded: uint32) == dictionary)
		}
		#expect(try dictionary.mlsEncoded() == Data([0x03, 0x00, 0x01, 0x00]))
	}

	@Test("descending ids reject as unsorted", .disabled("pending implementation"))
	func unsortedRejects() {
		let bytes: [UInt8] = [0x06, 0x00, 0x02, 0x00, 0x00, 0x01, 0x00]
		#expect(throws: AppDataDictionary.WireError.unsorted(0x0001)) {
			try decoded(bytes, width: .uint16)
		}
	}

	@Test("a repeated id rejects as duplicate", .disabled("pending implementation"))
	func duplicateRejects() {
		let bytes: [UInt8] = [0x06, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00]
		#expect(throws: AppDataDictionary.WireError.duplicate(0x0001)) {
			try decoded(bytes, width: .uint16)
		}
	}
}
