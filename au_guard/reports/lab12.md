# Лабораторная работа 12

Три bounded fuzz target используют рабочие decodeEvent, DecodeMarkReviewed и ArtifactReader. У каждого сохранены позитивный и минимум три отрицательных seed в testdata/fuzz. Аргументы фаззятся без Store и выполнения. Файловый target открывает synthetic fixture root один раз, проверяет regular descriptor, 64KiB и отсутствие внешнего sentinel через symlink.

Сохранённый seed с байтом ff в message выявил принятие невалидного UTF-8: encoding/json заменяет его на U+FFFD. В evidence/lab12/utf8-before.txt зафиксировано реальное падение двух seed. Рабочий decoder теперь отклоняет невалидный UTF-8 до JSON; тот же corpus остаётся regression.

BenchmarkDecodeEvent: фиксированный вход меньше 512 байт, новый reader на итерацию, ReportAllocs; baseline и повтор по пять измерений. Профиль показывает стоимость строгого JSON decoder; полного копирования входа уже нет (bytes.NewReader). Поэтому pooling и ослабление проверки не вводились: сохранена простая реализация, добавлена обязательная UTF-8 проверка. Небольшие изменения времени оцениваются как шум; безопасность имеет приоритет. Исходные результаты и heap top сохранены отдельно.

JSON slog содержит независимые серверные request_id и run_id на принятый pipeline. Начало и завершение коррелируются; ошибки имеют закрытые categories. TestRunCorrelationAndPrivateDebug ищет message marker, token и Authorization в журнале. Диагностический сервер отключён по умолчанию, принимает только 127.0.0.1:6060, имеет отдельный private mux и таймауты. На API /debug/pprof/ возвращает 404. При остановке оба сервера получают общий Shutdown context на 5 секунд и завершаются до закрытия Store.

Все fuzz-прогоны ограничены 15 секундами и двумя workers на ВМ с 4ГБ RAM; это поиск контрпримеров, а не доказательство безопасности. Полные проверки, race, vet и воспроизводимые измерения: evidence/lab12/. Проверенная версия: тег lab12.

Actual runs on 04.12.2026: JSON 6437 executions; typed arguments 464300; confined paths 896025. All three passed. Benchmark median 1651 -> 1683 ns/op (+1.94%); 840 B/op and 10 allocs/op unchanged. No reliable speed improvement claimed; UTF-8 validation retained.
