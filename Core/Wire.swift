import Foundation

enum Wire {
    static let mtu = 1280
    static let maximum = 48
    static func u16(_ bytes: [UInt8], _ offset: Int) -> Int {
        Int(bytes[offset]) << 8 | Int(bytes[offset + 1])
    }
    static func ipv4(_ data: Data) -> [UInt8]? {
        let b = [UInt8](data)
        guard (20...mtu).contains(b.count), b[0] >> 4 == 4 else { return nil }
        let header = Int(b[0] & 15) * 4
        guard header >= 20, header <= b.count, u16(b, 2) == b.count else { return nil }
        return b
    }
    static func permitted(_ data: Data, source: [UInt8]) -> Bool {
        guard let b = ipv4(data), Array(b[12..<16]) == source, [1, 6, 17].contains(Int(b[9])) else { return false }
        let dest = b[16..<20].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        // Conservative rejection of non-public destinations; mirrors the server
        // policy for ordinary public traffic and never relaxes server validation.
        let excluded: [(UInt32, Int)] = [
            (0x00000000, 8), (0x0a000000, 8), (0x64400000, 10), (0x7f000000, 8),
            (0xa9fe0000, 16), (0xac100000, 12), (0xc0000000, 24), (0xc0000200, 24),
            (0xc0a80000, 16), (0xc6120000, 15), (0xc6336400, 24), (0xcb007100, 24),
            (0xe0000000, 4), (0xf0000000, 4)]
        return !excluded.contains { network, prefix in
            let mask = UInt32.max << (32 - prefix)
            return dest & mask == network & mask
        }
    }
    static func encode(_ sequence: UInt64, _ packets: [Data]) throws -> Data {
        guard packets.count <= maximum else { throw NovaError.message("Слишком большая группа") }
        var result = Data("NVP2".utf8)
        for shift in stride(from: 56, through: 0, by: -8) {
            result.append(UInt8(truncatingIfNeeded: sequence >> shift))
        }
        result.append(UInt8(packets.count >> 8)); result.append(UInt8(packets.count & 255))
        for packet in packets {
            guard ipv4(packet) != nil else { throw NovaError.message("Некорректный IPv4-пакет") }
            result.append(UInt8(packet.count >> 8)); result.append(UInt8(packet.count & 255))
            result.append(packet)
        }
        return result
    }
    static func decode(_ data: Data, destination: [UInt8]) throws -> (UInt64, [Data]) {
        let b = [UInt8](data)
        guard b.count >= 14, b.count <= 65536, Array(b[0..<4]) == Array("NVP2".utf8), u16(b, 12) <= maximum else {
            throw NovaError.message("Некорректный заголовок NVP/2")
        }
        let sequence = b[4..<12].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        var offset = 14
        var packets: [Data] = []
        for _ in 0..<u16(b, 12) {
            guard offset + 2 <= b.count else { throw NovaError.message("Обрезанная длина") }
            let count = u16(b, offset); offset += 2
            guard count >= 20, count <= mtu, offset + count <= b.count else { throw NovaError.message("Обрезанный пакет") }
            let packet = Data(b[offset..<(offset + count)]); offset += count
            guard let ip = ipv4(packet), Array(ip[16..<20]) == destination else {
                throw NovaError.message("Неверное назначение пакета")
            }
            packets.append(packet)
        }
        guard offset == b.count else { throw NovaError.message("Лишние байты в группе") }
        return (sequence, packets)
    }
}
