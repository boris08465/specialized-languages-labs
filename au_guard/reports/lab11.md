# Лабораторная работа 11

## Архитектура тестов и security regression

Дата: 04.12.2026. Baseline лабораторной 10 был зелёным в обычном и race-прогоне. Снято исходное покрытие до добавления новых проверок; проценты и исходные go tool cover -func сохранены отдельно. Все тесты работают с синтетическими данными и отдельными t.TempDir/SQLite, без внешнего API или реальных credentials.

В HTTP regressionIngestor содержит calls/gotEvent/returnDecision/returnErr. Реальный Handler проверяется на правильный Event (200,calls=1) и неизвестное поле, второй JSON, Content-Type, severity и 1MiB overflow (соответствующий статус,calls=0). ResponseRecorder.Result закрывается. Request ID имеет 32 hex-символа, отличается от клиентского и совпадает с JSON-журналом; marker Message, token и Authorization в журнале отсутствуют.

Policy задана явной таблицей роль×tool с t.Run для каждой ячейки, включая owner и unknown tool. Отдельно проверены request-approval/confirm и пустой actor. Principal устанавливается только middleware на основании TokenRecord; тело с role отвергается до Ingestor.

Store regression меняет по одному actor_id, tool_name, event_id, resolution_code, args_hash и TTL. Отказ подтверждается не одним статусом: approval не consumed, ReviewLog/ключ отсутствуют и в audit есть denied. Независимость confirmer, повтор consumed и конкурентный consume сохранены из прошлой работы.

Trigger fail_audit проверяет RecordEvent по состоянию таблиц: после ошибки events=0, decisions=0, audit=0. В idempotency regression apply сначала вставляет собственный side_effects, затем возвращает ошибку: откатываются effect, consumption и key. Исправленный повтор создаёт один эффект, изменённый hash даёт ErrIdempotencyConflict, точный повтор возвращает те же JSON-байты с Replayed=true без apply. Обязательный тест запускает 10 одновременных запросов одного ключа и наблюдает apply=1 и SQL effects=1.

Карта гарантий:

| Гарантия | Тест | Наблюдаемый эффект |
| --- | --- | --- |
| отказ до приложения | TestHTTPRejectsBeforeIngestor | calls=0 для каждого отказа |
| ровно один JSON | TestRejectsSecondJSONValue | 400 и calls=0 |
| полномочия только из TokenRecord | TestAuthenticationBoundary, TestPolicyMatrix | правильный Principal, явная allowlist |
| точное approval | TestApprovalCannotChangeArguments | не consumed, effects=0, audit denied |
| атомарность события | TestEventAndAuditRollbackTogether | 0/0/0 после trigger |
| rollback и replay | TestIdempotencyRejectsChangedPayload | эффект откатан, затем ровно 1 и exact JSON |
| конкурентный повтор | TestIdempotencyConcurrentApplyOnce | 10 запросов, apply=1, effects=1 |
| отсутствие утечки | TestHTTPRejectsBeforeIngestor | marker/token/Authorization отсутствуют в логе |

Найденная ранее регрессия signal/fd cancellation остаётся отдельным TestClosedDescriptorAfterSignalIsCancellation и повторными process-тестами. Новые ассерты не изменены под ошибочное поведение. Строковое покрытие не доказывает корректность смысла; отчёт связывает его с конкретными наблюдаемыми гарантиями. Полные проверки, race, vet и coverage до/после находятся в evidence/lab11/. Версия: lab11 и тег lab11.

Измерение на той же ВМ: общее покрытие 74.5% → 76.0% (+1.5 процентного пункта). Новые проверки целенаправленно покрывают отказы и транзакционные эффекты.
