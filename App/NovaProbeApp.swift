import SwiftUI
import UniformTypeIdentifiers

@main
struct NovaProbeApp: App {
    var body: some Scene { WindowGroup { ProbeView() } }
}

struct ProbeView: View {
    @State private var config: Configuration?
    @State private var importing = false
    @State private var running = false
    @State private var diagnostic = ""
    @State private var message = "Импортируйте личный client.json из пакета Windows."

    var body: some View {
        NavigationStack {
            Form {
                Section("Проверка канала NVP/2") {
                    Text("Это тест соединения внутри приложения. Интернет других приложений через него не проходит.")
                    if let config = config { Text(config.host).font(.footnote) }
                    Button("Импортировать client.json") { importing = true }.disabled(running)
                    Button(running ? "Проверяем…" : "Проверить канал") {
                        guard let config = config else { return }
                        running = true
                        message = "Создаём HTTPS-сессию и отправляем DNS-пакет через сервер…"
                        Task { @MainActor in
                            do {
                                let result = try await Probe(config).run()
                                message = "Канал работает. DNS-ответов: \(result.answers). Время: \(result.milliseconds) мс. Это не доказательство обхода белого списка."
                            } catch {
                                message = "Проверка не прошла: \(error.localizedDescription)"
                            }
                            running = false
                        }
                    }.disabled(config == nil || running)
                    Text(message).textSelection(.enabled)
                }
                Section("Исследование ограничений") {
                    Button("Диагностика соединения") {
                        guard let config = config else { return }
                        running = true
                        Task { @MainActor in
                            diagnostic = await Probe(config).diagnose()
                            running = false
                        }
                    }.disabled(config == nil || running)
                    if !diagnostic.isEmpty {
                        Text(diagnostic).font(.footnote).textSelection(.enabled)
                        ShareLink(item: diagnostic) { Text("Поделиться отчётом") }
                    }
                }
                Section("Как проверить мобильную сеть") {
                    Text("Сначала выполните проверку по Wi-Fi. Затем отключите Wi-Fi в Настройках, включите мобильные данные и повторите тест. Другие VPN должны быть отключены.")
                }
                Section("Личные настройки") {
                    Text("Ключ хранится только в памяти этого приложения и очищается после завершения его процесса. Не загружайте client.json на GitHub. После перезапуска импортируйте файл снова.")
                }
            }.navigationTitle("NovaProbe")
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.json]) { result in
            do {
                let url = try result.get()
                let access = url.startAccessingSecurityScopedResource()
                defer { if access { url.stopAccessingSecurityScopedResource() } }
                let data = try Data(contentsOf: url, options: .mappedIfSafe)
                guard data.count <= 16384 else { throw NovaError.message("Слишком большой файл") }
                let value = try JSONDecoder().decode(Configuration.self, from: data)
                try value.validate()
                config = value
                message = "Настройки импортированы. Можно проверить канал."
            } catch { message = "Импорт не выполнен: \(error.localizedDescription)" }
        }
    }
}
