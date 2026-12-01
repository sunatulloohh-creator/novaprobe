import Foundation

struct Vector: Decodable {
    let sequence: UInt64
    let packets: [String]
    let encoded: String
    let destination: String
}
struct FuzzCase: Decodable { let encoded: String; let accepted: Bool }

let path = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "/work/Tests/vectors.json"
let vectors = try JSONDecoder().decode([Vector].self, from: Data(contentsOf: URL(fileURLWithPath: path)))
var passed = 0
for vector in vectors {
    let packets = vector.packets.map { Data(base64Encoded: $0)! }
    let expected = Data(base64Encoded: vector.encoded)!
    let result = try Wire.encode(vector.sequence, packets)
    precondition(result == expected, "Python/Swift encoder mismatch")
    let decoded = try Wire.decode(result, destination: Configuration.ipv4(vector.destination)!)
    precondition(decoded.0 == vector.sequence && decoded.1 == packets, "Python/Swift decoder mismatch")
    var mutated = result
    mutated.append(0)
    do { _ = try Wire.decode(mutated, destination: Configuration.ipv4(vector.destination)!); fatalError("Trailing data accepted") }
    catch { }
    passed += 1
}
if let first = vectors.first(where: { !$0.packets.isEmpty }) {
    let packet = Data(base64Encoded: first.packets[0])!
    precondition(Wire.permitted(packet, source: [10,233,79,2]))
    precondition(!Wire.permitted(packet, source: [192,168,1,2]))
    var multicast = [UInt8](packet)
    multicast.replaceSubrange(16..<20, with: [224,0,0,251])
    precondition(!Wire.permitted(Data(multicast), source: [10,233,79,2]))
    for size in 0..<20 {
        precondition(Wire.ipv4(Data(repeating: 0, count: size)) == nil)
    }
}
let json = "{\"host\":\"xn--2-itba.proftjk.online\",\"connect_ip\":\"94.156.236.154\",\"port\":443,\"token\":\"" + String(repeating: "a", count:64) + "\"}"
let config = try JSONDecoder().decode(Configuration.self, from: Data(json.utf8))
try config.validate()
let fuzzURL = URL(fileURLWithPath: path).deletingLastPathComponent().appendingPathComponent("fuzz.json")
let fuzz = try JSONDecoder().decode([FuzzCase].self, from: Data(contentsOf: fuzzURL))
var fuzzPassed = 0
for item in fuzz {
    let data = Data(base64Encoded: item.encoded)!
    var accepted = false
    do { _ = try Wire.decode(data, destination: [1,1,1,1]); accepted = true }
    catch { }
    precondition(accepted == item.accepted, "Swift/Python malformed-frame behavior differs")
    fuzzPassed += 1
}
print("SWIFT_CODEC_OK vectors=\(passed), malformed_cases=\(fuzzPassed); Python interoperability and packet-policy checks passed")

let fixtureURL = URL(fileURLWithPath: path).deletingLastPathComponent().appendingPathComponent("dns-query-hex.txt")
let expectedHex = try String(contentsOf: fixtureURL, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
let dnsQuery = DNSPacket.make(source: [10,233,79,2], identity: 0x1234, port: 45000)
let actualHex = dnsQuery.map { String(format: "%02x", $0) }.joined()
precondition(actualHex == expectedHex, "DNS packet differs from Python probe")
var response = [UInt8](dnsQuery)
response.replaceSubrange(12..<16, with: [1,1,1,1])
response.replaceSubrange(16..<20, with: [10,233,79,2])
response.replaceSubrange(20..<24, with: DNSPacket.word(53) + DNSPacket.word(45000))
response[30] = 0x81; response[31] = 0x80
response[34] = 0; response[35] = 2
precondition(DNSPacket.answers(Data(response), lease: [10,233,79,2], identity: 0x1234, port: 45000) == 2)
precondition(DNSPacket.answers(Data(response), lease: [10,233,79,2], identity: 0xabcd, port: 45000) == nil)
precondition(DNSPacket.answers(Data(response), lease: [10,233,79,2], identity: 0x1234, port: 45001) == nil)
response[31] |= 3
precondition(DNSPacket.answers(Data(response), lease: [10,233,79,2], identity: 0x1234, port: 45000) == nil)
for count in 0..<dnsQuery.count {
 precondition(DNSPacket.answers(dnsQuery.prefix(count), lease: [10,233,79,2], identity: 0x1234, port: 45000) == nil)
}
print("DNS_PACKET_OK; Python byte parity, response validation, unrelated and truncated responses rejected")
