# ProxyInjector

## Обязательное делегирование

Рабочий чат может вести работу без сабагентов только при одной текущей задаче. При появлении двух или более текущих задач ведущий обязан сразу вызвать сабагентов и делегировать им конкретную работу, даже если задачи короткие. Отдельные шаги и уточнения одной задачи, завершённые, отменённые и явно поставленные на паузу задачи в порог не входят. Если инструмент запуска недоступен, сообщи точный блокер и веди самостоятельно не более одной текущей задачи. Ведущий отвечает за проверку и интеграцию. Правило не даёт разрешения на переписку с другими рабочими чатами.

This is the Windows x64 native project. Use [README](README.md) for supported configurations, [PIPELINE](PIPELINE.md) for the component boundaries and [TESTING](TESTING.md) for the existing checks. Review the matching code in `Injector`, `ProxyPayload`, `TestClient` and `BridgeTest` when a contract changes.

The project build entry is `build.bat`. Distinguish a successful build from a verified integration in a consuming application. Use test inputs for examples and remove proxy credentials from evidence.
