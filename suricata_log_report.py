import argparse
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


ALERT_PATTERN = re.compile(
    r"^(?P<timestamp>\S+)\s+\[\*\*\]\s+"
    r"\[(?P<gid>\d+):(?P<sid>\d+):(?P<rev>\d+)\]\s+"
    r"(?P<message>.*?)\s+\[\*\*\](?P<metadata>.*)$"
)
CLASSIFICATION_PATTERN = re.compile(r"\[Classification:\s*(.*?)\]")
PRIORITY_PATTERN = re.compile(r"\[Priority:\s*(\d+)\]")
FLOW_PATTERN = re.compile(
    r"\{(?P<protocol>[^}]+)\}\s+(?P<src>\S+)\s+->\s+(?P<dest>\S+)"
)


def parse_alert(line: str):
    """Возвращает разобранное событие fast.log или None для несовпавшей строки."""
    match = ALERT_PATTERN.match(line.strip())
    if not match:
        return None

    values = match.groupdict()
    metadata = values.pop("metadata")
    classification_match = CLASSIFICATION_PATTERN.search(metadata)
    priority_match = PRIORITY_PATTERN.search(metadata)
    flow_match = FLOW_PATTERN.search(metadata)

    alert = {
        "timestamp": values["timestamp"],
        "signature": {
            "gid": int(values["gid"]),
            "sid": int(values["sid"]),
            "rev": int(values["rev"]),
        },
        "message": values["message"],
        "classification": classification_match.group(1) if classification_match else None,
        "priority": int(priority_match.group(1)) if priority_match else None,
        "protocol": flow_match.group("protocol") if flow_match else None,
        "source": flow_match.group("src") if flow_match else None,
        "destination": flow_match.group("dest") if flow_match else None,
    }
    return alert


def build_report(log_path: Path):
    alerts = []
    unparsed_count = 0

    with log_path.open("r", encoding="utf-8", errors="replace") as log_file:
        for line in log_file:
            if not line.strip():
                continue
            alert = parse_alert(line)
            if alert is None:
                unparsed_count += 1
            else:
                alerts.append(alert)

    priorities = Counter(
        str(alert["priority"]) if alert["priority"] is not None else "не указан"
        for alert in alerts
    )
    signatures = Counter(
        f"{alert['signature']['gid']}:{alert['signature']['sid']}:{alert['signature']['rev']}"
        for alert in alerts
    )
    sources = Counter(alert["source"] for alert in alerts if alert["source"])
    destinations = Counter(alert["destination"] for alert in alerts if alert["destination"])

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_file": str(log_path.resolve()),
        "summary": {
            "alert_count": len(alerts),
            "unparsed_nonempty_lines": unparsed_count,
            "first_alert_timestamp": alerts[0]["timestamp"] if alerts else None,
            "last_alert_timestamp": alerts[-1]["timestamp"] if alerts else None,
            "by_priority": dict(priorities.most_common()),
            "top_signatures": [
                {"signature": signature, "count": count}
                for signature, count in signatures.most_common(10)
            ],
            "top_sources": [
                {"address": address, "count": count}
                for address, count in sources.most_common(10)
            ],
            "top_destinations": [
                {"address": address, "count": count}
                for address, count in destinations.most_common(10)
            ],
        },
        "alerts": alerts,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Разбирает лог Suricata fast.log и сохраняет отчёт в JSON."
    )
    parser.add_argument("log_file", type=Path, help="Путь к файлу fast.log")
    parser.add_argument(
        "--output",
        type=Path,
        help="Путь JSON-отчёта (по умолчанию suricata_report.json рядом с логом)",
    )
    args = parser.parse_args()

    log_path = args.log_file.expanduser().resolve()
    if not log_path.is_file():
        parser.error(f"Файл лога не найден: {log_path}")

    output_path = args.output or log_path.with_name("suricata_report.json")
    output_path = output_path.expanduser().resolve()
    report = build_report(log_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    print(f"Оповещений разобрано: {report['summary']['alert_count']}")
    print(f"Строк не распознано: {report['summary']['unparsed_nonempty_lines']}")
    print(f"JSON-отчёт сохранён: {output_path}")


if __name__ == "__main__":
    main()
