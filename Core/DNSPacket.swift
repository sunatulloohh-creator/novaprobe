import Foundation

enum DNSPacket {
    static func word(_ value: UInt16) -> [UInt8] {
        [UInt8(value >> 8), UInt8(value & 255)]
    }

    static func make(source: [UInt8], identity: UInt16, port: UInt16) -> Data {
        precondition(source.count == 4)
        var query = word(identity)
        query += [1,0,0,1,0,0,0,0,0,0,7]
        query += Array("example".utf8)
        query += [3]
        query += Array("com".utf8)
        query += [0,0,1,0,1]
        var udp = word(port)
        udp += word(53)
        udp += word(UInt16(8 + query.count))
        udp += [0,0]
        udp += query
        var header: [UInt8] = [0x45,0]
        header += word(UInt16(20 + udp.count))
        header += [0,1,0,0,64,17,0,0]
        header += source
        header += [1,1,1,1]
        var sum: UInt32 = 0
        for offset in stride(from: 0, to: header.count, by: 2) {
            sum += UInt32(header[offset]) << 8 | UInt32(header[offset+1])
        }
        while sum >> 16 != 0 { sum = (sum & 65535) + (sum >> 16) }
        let checksum = ~UInt16(sum)
        header[10] = UInt8(checksum >> 8); header[11] = UInt8(checksum & 255)
        return Data(header + udp)
    }

    static func answers(_ packet: Data, lease: [UInt8], identity: UInt16, port: UInt16) -> Int? {
        guard let bytes = Wire.ipv4(packet), bytes[9] == 17,
              Array(bytes[12..<16]) == [1,1,1,1], Array(bytes[16..<20]) == lease,
              Wire.u16(bytes,6) & 0x3fff == 0 else { return nil }
        let offset = Int(bytes[0] & 15) * 4
        guard bytes.count >= offset + 20,
              Wire.u16(bytes, offset) == 53, Wire.u16(bytes, offset+2) == Int(port),
              Wire.u16(bytes, offset+4) == bytes.count-offset else { return nil }
        let dns = offset + 8
        let flags = Wire.u16(bytes,dns+2)
        guard Wire.u16(bytes,dns) == Int(identity), flags & 0x8000 != 0,
              flags & 0x020f == 0, Wire.u16(bytes,dns+4) == 1,
              Wire.u16(bytes,dns+6) > 0 else { return nil }
        return Wire.u16(bytes,dns+6)
    }
}
