# au_guard

Учебное Go-приложение: потоковый JSONL ingest, ограниченный worker pool, безопасный файловый инструмент и последующие лабораторные. Каждый проверенный этап отмечен тегом labNN; отчёты сохранены в reports/labNN.md, фактические журналы в evidence/labNN/.

```bash
bash scripts/check.sh
./bin/au-guard ingest --input testdata/events.jsonl --workers 4 --queue 8
```

stdout ingest содержит JSONL-решения, stderr — компактную статистику и безопасные коды ошибок. Код 0 означает успех, 2 — аргументы, 3 — данные, 4 — I/O, 5 — deadline, 130 — отмену. Внешняя отмена управляет собственными pollable-дубликатами stdin/stdout; заимствованные потоки cli.Run не закрываются.

```bash
go run ./cmd/artifact-demo
```

Демонстрация read_artifact работает только с фиксированными синтетическими fixtures testdata/artifacts и атомарно обновляет исключённый из Git report.json. Произвольные инструменты из Event.Message не запускаются.

Модуль example.org/auguard расположен в au_guard/, отдельно от модуля lab01/. Точная версия Go записана в toolchain.txt. check включает форматирование, go vet, обычные тесты, CGO_ENABLED=1 go test -race и сборку. Основа среды и прежние проверки сохранены в evidence/lab01..lab05.

Лабораторная 7: `go run ./cmd/hash-demo` вычисляет SHA-256 фиксированного fixture через /usr/bin/sha256sum и атомарно обновляет локальный отчёт.

Лабораторная 8: `./bin/au-guard serve --addr 127.0.0.1:8080`; API GET /healthz, GET /readyz, POST /v1/events. Серверный request ID, строгий JSON и ограничение тела 1 MiB.

Лабораторная 9: сначала `./bin/au-guard token init --out-dir "$HOME/.config/au_guard"`, затем `./bin/au-guard serve --addr 127.0.0.1:8080 --artifact-root testdata/artifacts --tokens-file "$HOME/.config/au_guard/tokens.json"`. Init выводит только manifest с путями. Токены не выводятся. Защищённые /v1/ маршруты требуют Bearer; значения credentials нельзя помещать в историю команд. Образец формата: tokens.example.json.

Лабораторная 10: serve принимает `--db ./var/state.db`, транзакционно сохраняет события, decisions, audit и approvals в SQLite. Хранилище и конфигурация закрываются при завершении; var/ исключён из Git. Readiness проверяет БД.
