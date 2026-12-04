# Лабораторная работа 8

## Защищённый локальный HTTP API

Дата: 04.12.2026. Команда serve по умолчанию слушает 127.0.0.1:8080; на этой ступени внешние интерфейсы не разрешены, аутентификация добавляется в следующей работе. API использует интерфейсы Ingestor и Readiness, не меняя EventSource/Handler. CLI связывает их с существующим RuleHandler.

Собственный ServeMux обслуживает GET /healthz, GET /readyz и POST /v1/events; методы проверяются явно, 405 — JSON с method_not_allowed, неизвестный путь — 404. Content-Type должен быть application/json; тело ограничено MaxBytesReader до 1 MiB. Общая decodeEvent(raw,max) запрещает неизвестные поля, требует ровно одно значение и вызывает Validate. Статусы: плохой JSON/role/второй объект 400, Severity 11 — 422, тело больше 1 MiB — 413, метод GET /v1/events — 405, недоступная readiness — 503. Положительные /healthz и событие дают 200. Ответы сериализуются JSON Encoder.

Ingest получает r.Context. Отмена не превращается в успех (408), deadline даёт 504, остальные ошибки — статичный processing_failed/500. /readyz использует 500ms-контекст зависимости. /healthz не зависит от её готовности. HTTP Server задаёт ReadHeaderTimeout=2s, ReadTimeout=5s, WriteTimeout=5s, IdleTimeout=30s, MaxHeaderBytes=16KiB.

Внешняя middleware генерирует 16 случайных байт request ID и действует также для 404/405. Присланный X-Request-ID игнорируется. При отказе entropy возвращается 503. Структурированный лог содержит request_id, безопасное имя route, status, duration_ms; неизвестный путь заменяется на unmatched. Message, тело и Authorization не журналируются. Тесты с искусственными маркерами подтверждают отсутствие утечек.

Listener создаётся до сообщения listening; bind failure возвращает CLI 4. BaseContext связывает запросы с процессным context; после сигнала вызывается Shutdown с независимым 5s-контекстом и ожидается Serve. Интеграционный тест блокирует обработчик на context и доказывает его завершение при Shutdown. Живой сервер и HTTP-таблица проверяются отдельным локальным прогоном; после SIGINT процесс ожидается, порт освобождается.

Обязательные JSON-405 и неизвестный маршрут проверены. Дополнительный локальный rate limit на этой ступени не включён, полноценная защита от распределённой нагрузки не заявляется. Исходники и тесты: internal/httpapi, internal/cli/serve.go. Реальные check/race и HTTP-примеры: evidence/lab08/. Версия сохраняется коммитом lab08 и тегом lab08.
