# Лабораторная работа 14

Доменные Message/ToolSpec/Request/Response/ToolCall отделены от Chat Completions wire types. Старый ReplayModel лабораторной 2 оставлен для исторических tests; новые сценарии используют providers/replay с отдельной очередью на экземпляр. JSONL декодируется строго, максимум 64 KiB на строку, неизвестный case и исчерпание очереди — ошибки. Три fixtures: final, tool_call с сохранёнными ID/arguments и refusal; refusal никогда не преобразуется в вызов инструмента.

ValidateResponse принимает только три вида, объект аргументов и пределы 64 KiB. JSON Schema v0.4.3 непосредственно импортируется и закреплена в go.mod/go.sum/vendor. Схемы компилируются при регистрации; root object требует required и additionalProperties:false; внешние и dynamic references отклоняются до Resolve. Предметная валидация остаётся отдельной границей.

HTTP production constructor требует HTTPS, явный allowlist host, ключ в конфигурации из AU_GUARD_API_KEY; ошибки имеют закрытые коды и не включают ключ/тело/URL. Redirect запрещён, общий deadline 5s, ответ максимум 1 MiB. Повтор максимум один: только 429/5xx/временный transport; ожидание backoff прерывается context. Structured mode требует заранее объявленную capability; 400 не вызывает fallback.

Поддержанная wire-подвыборка: ровно один choice; stop для final/refusal; tool_calls для ровно одной function с непустым ID. Неизвестный finish_reason и одновременно refusal/function отклоняются. История сохраняет assistant tool_calls и tool_call_id результата. Тесты проверяют преобразование request, точные arguments, structured envelope, два последовательных запроса, redirects, malformed/trailing/oversize JSON, 401 (1 attempt), 429/503 (2 attempts) и deadline. Зависший httptest handler имеет отдельный cleanup channel, чтобы тест timeout не блокировал закрытие сервера.

CLI: `bin/au-guard model --case plain|lookup|refusal`; replay доступен без API-ключа. HTTP включается только --provider http с явным endpoint/allowed-host/model. Реальные внешние API в выполнении не использовались. Результаты: evidence/lab14/provider-tests.txt, gate.txt; проверенная версия — lab14.
