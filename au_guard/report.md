# Лабораторная работа 10

## SQLite, транзакции и долговременный аудит

Дата: 04.12.2026. Получен единственный новый модуль github.com/mattn/go-sqlite3@v1.14.49; версия и checksum фиксируются в go.mod/go.sum. CGO_ENABLED=1 и GCC обязательны; после явного download проверка снова работает с GOPROXY=off. Используется фактический Go из исходного паспорта (1.27.4-X:nodwarf5), а не подставленная версия примера.

Store открывает приватный каталог 0700 и обычный файл БД без symlink с mode 0600. Путь кодируется через url.URL, внешние запросы не задают DSN. Параметры _foreign_keys=on, _busy_timeout=5000 и _txlock=immediate применяются к соединению; MaxOpen/MaxIdle равны 1. Ping выполняется до listener. Две embedded SQL-миграции и schema_migrations применяются транзакционно и только один раз. Временные UTC-значения имеют RFC3339Nano-совместимый формат с фиксированной точностью, чтобы сравнения срока в SQL оставались упорядоченными.

RecordEvent проверяет Event и соответствие Decision (ID, action/reason по Severity), затем в одной SQL-транзакции вставляет event, decision и allowed ingest audit. Любая ошибка откатывает всё. Значения передаются через ?, поэтому x'); DROP TABLE audit;-- сохраняется как Message. ID уникален: повтор возвращает конфликт, не UPDATE. Чтения заново валидируют событие и согласованность решения.

Долговременные approvals сохраняют actor/confirmer/tool/target/hash/status/expiry. Confirm/consume используют условный UPDATE и RowsAffected=1, проверяют независимую роль и binding. Review записывается только в этой же БД, без внешнего эффекта в транзакции. Expired возвращает 410, consumed/conflicting — 409; отказ получает отдельный безопасный audit. Store реализует тот же Backend, что Memory предыдущей работы.

ExecuteAction(ctx, ActionRequest{ActorID,Key,Tool,ArgsHash,ApprovalID}, apply) сначала ищет actor/key. Совпадающие tool/hash возвращают сохранённые точные JSON-байты с Replayed=true без apply; изменённые значения дают ErrIdempotencyConflict. Для нового ключа consume approval, apply SQL-эффекта, allowed audit и idempotency result выполняются в одной транзакции. Ошибка откатывает также consumption и review. Уникальный конфликт перечитывает сохранённый результат после Rollback. Immediate transaction сериализует конкурирующих писателей; это не гарантия exactly-once для внешнего процесса/файла.

HTTP /v1/events отвечает успехом только после Commit, дубликат даёт 409. serve принимает --db, использует Store для readiness и approvals. Дополнительный Idempotency-Key позволяет повторить mark_reviewed без нового эффекта; ответ помечается Idempotency-Replayed. Без ключа прежний контракт остаётся одноразовым (повтор approval даёт 409).

Тесты на отдельной БД t.TempDir проверяют SQL payload, event_id uniqueness, foreign_keys=1, busy_timeout=5000, сохранение события/решения и confirmed approval после перезапуска, конкурентный key (apply=1), побайтный replay после нового Open, конфликт изменённых tool/hash и rollback через trigger fail_audit. При отказе audit после event/decision обе таблицы пусты; при отказе audit действия approval остаётся confirmed, review и idempotency отсутствуют. Успешный retry проходит после удаления trigger.

Retention: события предполагается хранить 90 дней, audit не удаляется. Автоматическая очистка не включена, чтобы не удалять активные approval и связанные evidence и не нарушать FK. Append-only относится к API приложения; владелец DB-файла может изменить его вне приложения, tamper-proof не заявляется. База и локальные секреты исключены из Git. Реальные check/race и durable-тесты: evidence/lab10/. Версия: lab10 и тег lab10.
