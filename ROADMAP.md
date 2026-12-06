# Годовой план развития argv-guard-mcp

**Старт:** декабрь 2026  
**Главная цель:** вырастить `argv-guard-mcp` из исследовательского прототипа в серьёзный open-source SAST-инструмент для безопасности MCP-серверов и AI-агентов (сильный публичный инженерный кейс и база для портфолио в AI Security).  
**Ритм:** 2+ часа каждый день (~700 часов за год), минимум один измеримый шаг в день.

---

## Q1 · Реальный мир и CI-интеграция (месяцы 1–3)

**Фокус:** перейти от синтетических фикстур к реальным репозиториям и сделать инструмент готовым к подключению в чужой CI.

- [x] Собрать размеченный корпус из 50–100 публичных MCP-серверов (Python и TypeScript/JavaScript) и прогнать текущий анализатор (60 репозиториев в [benchmarks/corpus.jsonl](benchmarks/corpus.jsonl), [benchmarks/baseline-v3.md](benchmarks/baseline-v3.md)).
- [x] Замерить базовые `precision` / `recall` на независимых репозиториях и зафиксировать методику оценки ([benchmarks/baseline-v1.md](benchmarks/baseline-v1.md), [benchmarks/baseline-v2.md](benchmarks/baseline-v2.md)).
- [x] Разобрать и устранить главные источники ложных срабатываний и пропусков из реального корпуса ([docs/q1-sprint1.md](docs/q1-sprint1.md), [benchmarks/baseline-v2.md](benchmarks/baseline-v2.md)).
- [x] Расширить базу знаний (`argvguard/kb`) по самым частым CLI-инструментам (`git`, `kubectl`, `docker`, `curl`, `ssh`, `helm`, `rg`, `ffmpeg` и др.).
- [x] Добавить экспорт результатов в **SARIF 2.1.0** (`argvguard/report/sarif_report.py`, `--format sarif`).
- [x] Сделать готовый **GitHub Action** для `scan` и `verify-fix` на Pull Request ([action.yml](action.yml), [docs/github-action.md](docs/github-action.md)).

**Критерий готовности Q1:** анализатор проверен на независимом корпусе с опубликованными метриками, а любой MCP-репозиторий может подключить проверку в GitHub Actions за 5 минут.

---

## Q2 · Глубина статического анализа (месяцы 4–6)

**Фокус:** усилить ядро анализа так, чтобы оно работало на реальной архитектуре проектов, а не только на плоских функциях.

- [x] Реализовать межпроцедурный dataflow/taint-анализ: отслеживание аргументов через хелперы, обёртки и импорты между файлами (`argvguard/static/python_backend.py`, `argvguard/static/python_reach.py`, `tsjs/extract.js`, `argvguard/static/tsjs_backend.py`, [benchmarks/baseline-v4.md](benchmarks/baseline-v4.md)).
- [x] Поддержать типовые паттерны MCP SDK: декораторы, схемы валидации (Pydantic, Zod), пользовательские гварды и нормализаторы (`argvguard/static/python_backend.py`, `tsjs/extract.js`, `tests/test_schemas.py`).
- [x] Усилить `verify-fix`: точное сопоставление вызовов после рефакторинга и понятные отчёты по diff (`argvguard/cli.py`, `argvguard/report/verify_report.py`, `tests/test_verify_fix.py`).
- [x] Добавить бенчмарки производительности и кеширование анализа на крупных репозиториях (`argvguard/static/cache.py`, `--cache-dir`/`--no-cache`, [scripts/bench_perf.py](scripts/bench_perf.py), [benchmarks/perf-q2.md](benchmarks/perf-q2.md)).

**Критерий готовности Q2:** межпроцедурный анализ и diff-проверка работают стабильно на реальных многофайловых MCP-серверах с измеримым временем прогона.

---

## Q3 · Расширение классов угроз MCP (месяцы 7–9)

**Фокус:** выйти за рамки одного CWE-88 на смежные критичные классы уязвимостей в MCP tool handlers.

- [x] Command injection (`CWE-78`) — небезопасные shell-вызовы и интерполяция аргументов (`argvguard/static/python_q3.py`, `tsjs/q3_extract.js`, `argvguard/static/detect.py`, `tests/test_q3_threats.py`).
- [x] Path traversal (`CWE-22`) — доступ к файловой системе по невалидированным параметрам инструмента (`argvguard/static/python_q3.py`, `tsjs/q3_extract.js`, `argvguard/static/detect.py`, `tests/test_q3_threats.py`).
- [x] SSRF в tool handlers (`CWE-918`) — неконтролируемые URL и исходящие запросы из параметров модели (`argvguard/static/python_q3.py`, `tsjs/q3_extract.js`, `argvguard/static/detect.py`, `tests/test_q3_threats.py`).
- [x] Границы доверия и утечка чувствительных данных в ответах и сообщениях об ошибках инструментов (`CWE-200` / `CWE-209`, единый мульти-CWE конвейер, `--cwe`, SARIF/JSON/verify-fix, [benchmarks/baseline-q3.md](benchmarks/baseline-q3.md)).

**Критерий готовности Q3:** инструмент покрывает ключевые классы уязвимостей MCP-серверов на едином конвейере анализа и отчётности.

---

## Q3.5 · Доработка ядра, точность и зрелость (перед статьёй и релизом)

**Фокус:** превратить рабочую первую версию мульти-CWE анализатора в надёжный инструмент с подтверждённым качеством, прежде чем выходить в публичный аудит, статью и релиз.

- [x] **Триаж и метрики Q3 на реальном корпусе:** вручную разметить выборку находок `CWE-78`, `CWE-22`, `CWE-918`, `CWE-200/209` из [benchmarks/baseline-q3.md](benchmarks/baseline-q3.md) (TP/FP), зафиксировать `precision` / `recall` и устранить главные источники ложных срабатываний и пропусков (особенно по `CWE-22` и `CWE-918`) ([benchmarks/baseline-q3-triage.md](benchmarks/baseline-q3-triage.md), `tests/test_q3_threats.py`).
- [x] **Межпроцедурный taint и гварды для Q3:** распространить межпроцедурный dataflow (хелперы-валидаторы путей, обёртки HTTP-клиентов, кастомные redaction-функции) между файлами по аналогии с `CWE-88` (`argvguard/static/python_q3.py`, `tsjs/q3_extract.js`, `argvguard/static/tsjs_backend.py`, [benchmarks/baseline-q3-triage.md](benchmarks/baseline-q3-triage.md)).
- [x] **Обновление Web UI и CI-интеграции под мульти-CWE:** поддержка всех классов угроз и фильтра `--cwe` в `argvguard/web`, визуализация taint-цепочек и diff в UI, добавление входа `cwe` в [action.yml](action.yml) и [docs/github-action.md](docs/github-action.md) (`argvguard/web/server.py`, `argvguard/web/index.html`, `tests/test_q3_threats.py`).
- [x] **Подтверждение находок (dynamic/PoC harness):** заполнить `Evidence.dynamic` — изолированный sandbox-харнесс для воспроизводимой проверки критичных находок и отсечения теоретических срабатываний (`argvguard/dynamic/`, `--verify-dynamic`, `verify-poc`, Console/JSON/SARIF/Web UI, `tests/test_dynamic_poc.py`).
- [x] **Расширение корпуса и регрессионных бенчмарков:** расширить `benchmarks/corpus.jsonl` до 100+ актуальных MCP-серверов (включая Go) и автоматизировать регрессионный контроль точности и скорости в CI (105 серверов: Python 41 / TS 46 / Go 18 в [benchmarks/corpus.jsonl](benchmarks/corpus.jsonl), [scripts/regression_gate.py](scripts/regression_gate.py), [benchmarks/regression-q3.5.md](benchmarks/regression-q3.5.md), [.github/workflows/ci.yml](.github/workflows/ci.yml), `tests/test_regression_gate.py`).
- [x] **Документация правил и инженерная полировка:** каталог всех правил SARIF с примерами `vulnerable` / `safe` / `fix`, выравнивание edge cases между Python и TS/JS бэкендами, доведение UX CLI и отчётов ([docs/rules.md](docs/rules.md), `helpUri` в `sarif_report.py`, `argv-guard rules` / `--version`, фикс concise arrow-return в `tsjs/q3_extract.js`, `tests/test_rules_and_parity.py`).

**Критерий готовности Q3.5:** подтверждённый высокий `precision` по всем 5 классам угроз на расширенном корпусе, межпроцедурный анализ для Q3, обновлённый Web UI / GitHub Action и полная документация правил.

---

## Q4 · Экосистема, исследование и релиз (месяцы 10–12)

**Фокус:** превратить доведённый до зрелости инструмент в узнаваемый open-source проект с подтверждённым эффектом в реальной экосистеме.

- [x] Добавить поддержку третьего языка (Go — заметная часть MCP-серверов написана на нём) (`goext/`, `argvguard/static/go_backend.py`, интеграция в CLI/cache/UI/Docker/CI, `tests/test_go_backend.py`).
- [ ] Провести масштабный аудит публичных MCP-серверов, ответственно передать реальные подтверждённые находки мейнтейнерам (responsible disclosure / advisories) (в работе: прогнано 72 публичных сервера / 9 340 файлов — 55 Python/TS + 17 Go, подтверждено 6 кейсов в очереди disclosure — [benchmarks/audit-q4.md](benchmarks/audit-q4.md); осталось отправить private advisories мейнтейнерам).
- [x] Опубликовать технический отчёт / статью с методологией, статистикой по всем классам угроз и разбором реальных кейсов ([docs/research-report-2026.md](docs/research-report-2026.md)).
- [x] Довести поставку до зрелого релиза: публикация в PyPI / Docker, версионирование, стабильный CI и публичная демо-страница (`v1.0.0` в `pyproject.toml` / `argvguard/__init__.py`, [CHANGELOG.md](CHANGELOG.md), [.github/workflows/release.yml](.github/workflows/release.yml), multi-stage [Dockerfile](Dockerfile), обновлённое демо `docs/demo/`).

**Критерий готовности Q4:** опубликованный зрелый open-source инструмент с реальными кейсами, внешними проверками и полной документацией.

---

## Правила фокуса на год

1. **Один репозиторий.** Новые идеи утилит, игр и экспериментов записываются в отдельный список-парковку (`ideas.md`), но не превращаются в новые проекты.
2. **Смена контекста — внутри проекта.** Если устал от AST и правил анализа, переключайся на `argvguard/web` (визуализация графа потоков и diff), бенчмарки, CI, документацию или парсинг нового языка в этом же репозитории.
3. **Ежедневный квант прогресса.** Каждый день закрывать одну маленькую, но завершённую единицу работы: новый реальный кейс, правило в `kb/`, фикс ложного срабатывания, тест или улучшение отчёта.

---

## Первые шаги (ближайшие 2 недели)

- [x] Провести аудит текущего кода в `argvguard/static` и `argvguard/kb`, выписать конкретные ограничения ([docs/q1-audit.md](docs/q1-audit.md)).
- [x] Собрать список первых 20–30 открытых MCP-серверов для реального прогона ([benchmarks/corpus.jsonl](benchmarks/corpus.jsonl)).
- [x] Прогнать `argv-guard` на этом корпусе и классифицировать все находки (true positive / false positive / пропуски) ([benchmarks/baseline-v1.md](benchmarks/baseline-v1.md)).
- [x] Оформить топ-5 повторяющихся проблем в задачи на первый спринт Q1 ([docs/q1-sprint1.md](docs/q1-sprint1.md)).
