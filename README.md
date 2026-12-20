# Система проверки и отчётности

Проект собирает результаты проверок VirusTotal и Vulners, разбирает оповещения Suricata `fast.log` и сохраняет данные в JSON и PNG.

## Что делает программа

При запуске `main.py` программа:

1. Проверяет IP-адрес, домен и локальный файл через VirusTotal.
2. Формирует `virustotal_report.json` с результатами и сводкой обнаружений.
3. Проверяет указанный пакет Linux через Vulners и сохраняет ответ в `vulners_report.json`.
4. Создаёт общую PNG-сводку VirusTotal и Vulners в `security_reports.png`.
5. Если найден лог `SuricataLogs\fast.log` относительно текущей рабочей папки, разбирает его, сохраняет `suricata_report.json` и создаёт `suricata_report.png`.

Пути к отчётам и PNG внутри `main.py` привязаны к папке, где находится `main.py`. Путь к входному Suricata-логу в `main.py` — `./SuricataLogs/fast.log`, то есть он ищется относительно текущей рабочей папки запуска.

## Требования

- Python 3.10 или новее.
- Пакеты `requests`, `pandas`, `matplotlib`.
- API-ключ VirusTotal и API-ключ Vulners.

Установка пакетов в виртуальное окружение проекта:

```powershell
.\.venv\Scripts\python.exe -m pip install requests pandas matplotlib
```

Задайте ключи в PowerShell для текущего окна:

```powershell
Set-Item Env:API-KEY-VT "ваш_ключ_virustotal"
Set-Item Env:VULNERS_API_KEY "ваш_ключ_vulners"
```

После задания переменных запустите программу из папки проекта:

```powershell
.\.venv\Scripts\python.exe .\main.py
```

## Модули и функции

### `main.py`

Основной сценарий программы.

- `make_report(kind, value, check)` вызывает проверку VirusTotal и подготавливает стандартный отчёт. Если объекта нет в базе, формирует краткую запись `no_report`.
- Проверяет IP `8.8.8.8`, домен `example.com` и файл, путь к которому задан в `file_path` в начале файла.
- Выводит сводку VirusTotal; подробные счётчики показывает для опасного или подозрительного результата.
- Запускает аудит пакета Linux через Vulners. ОС, версию дистрибутива и пакеты задаёт список в вызове `check_linux_packages`.
- Вызывает `create_visualization` из `visualize_reports.py`.
- Разбирает Suricata-лог через `build_report` и вызывает объект `SuricataReportVisualizer` для PNG.

### `my_virustotal.py`

Класс `MyVirusTotal` — клиент VirusTotal API v3. По умолчанию ключ берётся из `API-KEY-VT`.

- `check_ip(ip_address)` проверяет IPv4- или IPv6-адрес.
- `check_domain(domain)` проверяет доменное имя без URL-схемы и пути.
- `check_file(file_path, upload_if_unknown=False, wait_for_result=False, ...)` считает SHA-256 локального файла и ищет его в VirusTotal. Неизвестный файл загружается только при `upload_if_unknown=True`; размер для загрузки через этот метод ограничен 32 МБ.
- `get_analysis(analysis_id)` получает состояние анализа.
- `wait_for_analysis(analysis_id, ...)` опрашивает анализ, пока он не завершится или не истечёт тайм-аут.
- `detection_summary(item)` сводит счётчики вердиктов движков.
- `create_report(object_kind, value, vt_object)` формирует JSON-совместимый отчёт и предупреждение при вредоносных вердиктах.
- `save_report(report, output_path)` записывает JSON в UTF-8.
- Внутренний `_request(method, endpoint, ...)` выполняет запрос к API, разбирает JSON и переводит HTTP/сетевые ошибки в исключения клиента.
- `VirusTotalError` и `VirusTotalNotFound` — ошибки API и отсутствующего объекта.

### `my_vulners.py`

Класс `VulnersChecker` — клиент Vulners API. Ключ берётся из `VULNERS_API_KEY`.

- `check_software(vendor, product, version, ...)` проверяет совпадения для одного продукта и версии.
- `check_linux_packages(os_name, os_version, packages, ...)` проверяет список установленных Linux-пакетов. Для точного сопоставления передавайте версию пакетного менеджера и архитектуру, например `openssh-server 1:9.6p1-3ubuntu13.20 amd64`.
- `search(query, skip=0, size=20)` выполняет поисковый запрос Vulners.
- Внутренний `_post(endpoint, payload)` отправляет запрос, а `_as_results(payload)` приводит варианты формы ответа API к списку записей.
- `VulnersAPIError` сообщает об ошибке API или неожиданном формате ответа.

### `suricata_log_report.py`

Разбирает строки Suricata `fast.log` и формирует JSON.

- `parse_alert(line)` извлекает время, GID/SID/REV, сообщение правила, классификацию, приоритет, протокол, источник и назначение.
- `build_report(log_path)` возвращает словарь с массивом `alerts` и сводкой: количеством событий, границами времени, счётчиками приоритетов, частыми сигнатурами, источниками и назначениями.
- Командная строка принимает путь к логу и необязательный `--output`.

Пример отдельного запуска:

```powershell
.\.venv\Scripts\python.exe .\suricata_log_report.py "C:\SuricataLogs\fast.log"
```

По умолчанию JSON сохранится рядом с логом как `suricata_report.json`.

### `visualize_reports.py`

Использует `json`, `pandas` и `matplotlib` для общей диаграммы VirusTotal и Vulners.

- `load_json(path)` загружает JSON-файл, если он существует.
- `create_visualization(virustotal_path, vulners_path, output_path)` строит PNG с результатами VirusTotal и сведениями о применимых уязвимостях Vulners.
- Скрипт можно запускать отдельно с параметрами `--virustotal`, `--vulners` и `--output`.

### `visualize_suricata_report.py`

Класс `SuricataReportVisualizer` читает JSON-отчёт Suricata и строит отдельную PNG-сводку.

- `create_png(report_path, output_path=None)` отображает количество оповещений по приоритетам, самые частые сигнатуры и описания срабатываний: сообщение правила, классификацию, приоритет и число событий.
- Если путь `output_path` не передан, PNG создаётся рядом с JSON как `suricata_report.png`.

## Создаваемые файлы

- `virustotal_report.json` — отчёты IP, домена и файла.
- `vulners_report.json` — ответ Vulners по Linux-пакетам.
- `security_reports.png` — общая визуализация VirusTotal и Vulners.
- `suricata_report.json` — разобранные события `fast.log`.
- `suricata_report.png` — визуализация приоритетов, сигнатур и текстов правил Suricata.

Отсутствие вредоносных вердиктов или применимых уязвимостей означает только результат конкретной проверки по данным сервиса и не является гарантией безопасности.
