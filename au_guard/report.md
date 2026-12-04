# Лабораторная работа 9

## Аутентификация, роли и approvals

Дата: 04.12.2026. Команда token init --out-dir DIR создаёт только внешнюю конфигурацию: каталог 0700, три случайных 32-байтных секрета в Base64URL-файлах 0600 с O_EXCL и manifest tokens.json с actor_id, role и абсолютными путями. Повторный init не меняет существующие файлы. LoadTokens строго разбирает manifest, запрещает неизвестные поля/роли, дубли actor и credentials, проверяет 0600 и размещение вне Git checkout, в том числе после разрешения symlink. В памяти хранятся только SHA-256 credentials. Значения токенов не печатаются, не помещаются в Git или историю команд.

Middleware принимает ровно один Authorization: Bearer, проверяет Base64URL-форму и digest через ConstantTimeCompare. Отсутствующий, повторный или неправильный заголовок даёт 401 со статичным кодом. Principal содержит только actor и роль, устанавливается приватным ключом context после аутентификации. Роль из тела или дополнительного заголовка не принимается. Защищены все /v1/ маршруты; healthz/readyz остаются публичными локальными проверками.

Policy fail closed: reader читает артефакт; operator читает/хэширует и запрашивает approval mark_reviewed; administrator читает/хэширует и подтверждает заявку другого actor. Прямой mark запрещён всем ролям. Исполнение после approval разрешено только исходному operator. Неизвестные роли, инструменты и пустой actor запрещены. Табличный тест проверяет каждую ячейку.

MarkReviewedArgs содержит event_id и resolution_code из investigated/false_positive/follow_up. Строгий decoder отвергает неизвестные поля и второй JSON. SHA-256 считается от au_guard/mark_reviewed/v1\n и json.Marshal типизированной структуры, поэтому порядок ключей не меняет hash. Backend дополнительно пересчитывает hash из фактически выполняемых target/resolution. Клиентский готовый hash не принимается.

POST /v1/approvals создаёт pending с random ID, исходным actor, tool, target, canonical digest и сроком 2m. Независимый administrator подтверждает через отдельный endpoint, не выполняя действие. Consume под одним mutex заново проверяет status confirmed, actor/tool/target/hash, confirmer и TTL; только затем создаёт ReviewLog и переводит статус в consumed. Expired возвращает 410, повтор consumed — 409, изменённые actor/args — 403. В тесте два параллельных вызова дают ровно один эффект и один конфликт. Исходные Event/Decision не переписываются.

Read/hash endpoints принимают только path, проверяют server-side policy и делегируют Root-confined reader/fixed sha256sum. Reader на hash получает 403; поле executable — 400; traversal — 422. JSON bytes кодируются стандартным encoder-ом. Approval ID проверяется как серверный 32-символьный hex до журналирования, чтобы не переносить произвольный payload в поле audit.

Audit содержит request_id, actor_id, role, tool, outcome, approval_id и безопасный hash деталей; текст аргументов, payload, токен, credential digest и Authorization отсутствуют. Отказы исполнения тоже получают audit. В памяти approvals и ReviewLog защищены одним mutex. Это обеспечивает одноразовость в одном процессе, но теряет состояние при рестарте и не заменяет транзакцию; долговременная реализация добавляется в лабораторной 10.

Проверены аутентификация, файловые права, отказ повторного init, role matrix, canonicalization, изменение каждого binding, TTL, independent confirmation и concurrent replay, HTTP-цепочка с разными actor. Реальные тесты и check/race: evidence/lab09/. Положительный локальный цикл и отрицательные HTTP-статусы сохраняются без значений credentials. Версия: lab09 и тег lab09.
