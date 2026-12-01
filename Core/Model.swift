import Foundation

enum NovaError: LocalizedError {
    case message(String)
    var errorDescription: String? {
        switch self { case .message(let text): return text }
    }
}

struct Configuration: Codable {
    let host: String
    let connect_ip: String
    let port: Int
    let token: String

    func validate() throws {
        let hostCharacters = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")
        guard !host.isEmpty, host.unicodeScalars.allSatisfy({ hostCharacters.contains($0) }),
              (1...65535).contains(port), Self.ipv4(connect_ip) != nil,
              token.count == 64, token.allSatisfy({ $0.isHexDigit && $0.isASCII }) else {
            throw NovaError.message("Некорректный файл client.json")
        }
    }

    static func ipv4(_ text: String) -> [UInt8]? {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        let numbers = parts.compactMap { UInt8($0) }
        return numbers.count == 4 ? numbers : nil
    }
}

