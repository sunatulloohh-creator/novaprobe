import Foundation
import Security

private final class NoRedirect: NSObject, URLSessionTaskDelegate {
    private let lock = NSLock()
    private var observations: [String] = []
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    didFinishCollecting metrics: URLSessionTaskMetrics) {
        let rows = metrics.transactionMetrics.map { item -> String in
            func duration(_ start: Date?, _ end: Date?) -> String {
                guard let start = start, let end = end else { return "нет завершённого измерения" }
                return "\(Int(end.timeIntervalSince(start)*1000)) мс"
            }
            return "DNS: \(duration(item.domainLookupStartDate, item.domainLookupEndDate)); TCP: \(duration(item.connectStartDate, item.connectEndDate)); TLS: \(duration(item.secureConnectionStartDate, item.secureConnectionEndDate)); повторное соединение: \(item.isReusedConnection)"
        }
        lock.lock(); observations = rows; lock.unlock()
    }
    func report() -> String {
        lock.lock(); defer { lock.unlock() }
        return observations.isEmpty ? "Метрики соединения недоступны." : observations.joined(separator: "\n")
    }
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

struct ProbeResult {
    let answers: Int
    let milliseconds: Int
}

final class Probe {
    private let config: Configuration
    private let http: URLSession
    private let delegate: NoRedirect
    private struct Hello: Decodable {
        let session: String
        let address: String
        let mtu: Int
        let `protocol`: String
    }

    init(_ config: Configuration) {
        self.config = config
        let observer = NoRedirect()
        delegate = observer
        let settings = URLSessionConfiguration.ephemeral
        settings.tlsMinimumSupportedProtocolVersion = .TLSv13
        settings.timeoutIntervalForRequest = 8
        settings.timeoutIntervalForResource = 10
        settings.urlCache = nil
        settings.httpCookieStorage = nil
        settings.urlCredentialStorage = nil
        settings.httpShouldSetCookies = false
        settings.waitsForConnectivity = false
        http = URLSession(configuration: settings, delegate: observer, delegateQueue: nil)
    }

    func diagnose() async -> String {
        defer { http.invalidateAndCancel() }
        var lines = ["NovaProbe: диагностика HTTPS", "Дата UTC: \(ISO8601DateFormatter().string(from: Date()))", "Сервер: \(config.host):\(config.port)"]
        do {
            try config.validate()
            guard let url = URL(string: "https://\(config.host):\(config.port)/v1/health") else {
                throw NovaError.message("Неверный адрес")
            }
            // No owner token or session identifier is sent in this diagnostic.
            let (_, response) = try await http.data(from: url)
            lines.append("HTTP: \((response as? HTTPURLResponse)?.statusCode ?? 0)")
        } catch {
            let error = error as NSError
            lines.append("Ошибка: \(error.domain), код \(error.code)")
        }
        lines.append(delegate.report())
        lines.append("Отсутствие метрики не доказывает блокировку этого этапа. Сравните Wi-Fi и LTE при ограничениях и без них. Ключ не включён в отчёт.")
        return lines.joined(separator: "\n")
    }

    private func request(_ method: String, _ path: String, _ body: Data?, _ status: Int) async throws -> Data {
        guard let url = URL(string: "https://\(config.host):\(config.port)\(path)") else {
            throw NovaError.message("Неверное имя сервера")
        }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.httpBody = body
        request.setValue("Bearer \(config.token)", forHTTPHeaderField: "Authorization")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        if body != nil { request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type") }
        let (data, response) = try await http.data(for: request)
        guard let response = response as? HTTPURLResponse, response.statusCode == status,
              data.count <= 65536 else {
            let code = (response as? HTTPURLResponse)?.statusCode ?? 0
            throw NovaError.message("Сервер отклонил запрос: HTTP \(code)")
        }
        return data
    }

    func run() async throws -> ProbeResult {
        defer { http.invalidateAndCancel() }
        try config.validate()
        let began = ProcessInfo.processInfo.systemUptime
        let hello = try JSONDecoder().decode(Hello.self,
            from: await request("POST", "/v1/session", Data(), 201))
        guard hello.protocol == "NVP/2", hello.mtu == Wire.mtu,
              hello.session.count == 48,
              hello.session.allSatisfy({ "0123456789abcdef".contains($0) }),
              let lease = Configuration.ipv4(hello.address), Array(lease.prefix(3)) == [10,233,79],
              (2...17).contains(Int(lease[3])) else {
            throw NovaError.message("Некорректная сессия сервера")
        }
        let prefix = "/v1/session/\(hello.session)"
        do {
            let identity = UInt16.random(in: 0...65535)
            let port = UInt16.random(in: 40000...59999)
            let packet = DNSPacket.make(source: lease, identity: identity, port: port)
            let batch = try Wire.encode(1, [packet])
            _ = try await request("POST", prefix+"/up", batch, 204)
            var last: UInt64 = 0
            let deadline = ProcessInfo.processInfo.systemUptime + 10
            while ProcessInfo.processInfo.systemUptime < deadline {
                try Task.checkCancellation()
                let data = try await request("GET", prefix+"/down", nil, 200)
                let (sequence, packets) = try Wire.decode(data, destination: lease)
                guard sequence > last else { throw NovaError.message("Неверный номер группы") }
                last = sequence
                for packet in packets {
                    if let count = DNSPacket.answers(packet, lease: lease, identity: identity, port: port) {
                        _ = try? await request("POST", prefix+"/close", Data(), 204)
                        return ProbeResult(answers: count, milliseconds:
                            Int((ProcessInfo.processInfo.systemUptime-began)*1000))
                    }
                }
            }
            throw NovaError.message("DNS-ответ через туннель не получен")
        } catch {
            _ = try? await request("POST", prefix+"/close", Data(), 204)
            throw error
        }
    }
}
