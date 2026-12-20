import json
from datetime import datetime, timezone
from pathlib import Path
from my_vulners import VulnersChecker
from my_virustotal import MyVirusTotal, VirusTotalNotFound
from suricata_log_report import build_report as build_suricata_report
from visualize_reports import create_visualization
from visualize_suricata_report import SuricataReportVisualizer


vt = MyVirusTotal()

ip = "8.8.8.8"
domain = "example.com"
file_path = Path(r"C:\Users\User\Downloads\eicar.7z")


def make_report(kind, value, check):
    try:
        vt_object = check()
        return vt.create_report(kind, value, vt_object)
    except VirusTotalNotFound as error:
        summary = {
            "status": "no_report",
            "message": "Объект не найден в базе VirusTotal.",
        }
        return {
            "checked_at_utc": datetime.now(timezone.utc).isoformat(),
            "object": {"kind": kind, "value": str(value)},
            "detection_summary": summary,
            "alert": {"dangerous": False, "message": None},
            "virustotal": {"found": False, "message": str(error)},
        }


reports = {
    "ip": make_report("ip", ip, lambda: vt.check_ip(ip)),
    "domain": make_report("domain", domain, lambda: vt.check_domain(domain)),
    "file": make_report("file", file_path, lambda: vt.check_file(file_path)),
}

for report_name, report in reports.items():
    summary = report["detection_summary"]
    print(f"\n{report_name.upper()}: {report['object']['value']}")
    is_detailed = summary.get("dangerous", False) or summary.get("status") == "suspicious"
    if not is_detailed:
        print(summary["message"])
        continue

    print(f"Статус: {summary['status']}")
    print(
        "Обнаружения: "
        f"malicious={summary['malicious']}, "
        f"suspicious={summary['suspicious']}, "
        f"harmless={summary['harmless']}, "
        f"undetected={summary['undetected']}, "
        f"всего движков={summary['total_engines']}, "
        f"ошибки={summary['timeout'] + summary['failure'] + summary['type_unsupported']}"
    )
    print(summary["message"])
    if report["alert"]["dangerous"]:
        print(f"⚠️ {report['alert']['message']}")

program_dir = Path(__file__).resolve().parent
saved_to = vt.save_report(reports, program_dir / "virustotal_report.json")
print(f"\nJSON-отчёт сохранён: {saved_to}")


vulners = VulnersChecker()
result = vulners.check_linux_packages(
    os_name="ubuntu",
    os_version="24.04",
    packages=[
        "openssh-server 1:9.6p1-3ubuntu13.20 amd64",
    ],
)

vulners_report_path = program_dir / "vulners_report.json"
vulners_report_path.write_text(
    json.dumps(result, ensure_ascii=False, indent=2),
    encoding="utf-8",
)
print(f"\nJSON-отчёт Vulners сохранён: {vulners_report_path.resolve()}")

issues = result.get("issues", [])
print(f"\nПроверка уязвимостей Vulners: найдено пакетов — {len(issues)}")

if not issues:
    print("Vulners не вернул записей по переданным пакетам.")
else:
    for issue in issues:
        package = issue.get("package", "пакет не указан")
        version = issue.get("version", "версия не указана")
        advisories = issue.get("applicableAdvisories", []) or []
        print(f"\nПакет: {package} ({version})")

        if issue.get("fixedVersion"):
            print(f"Исправленная версия: {issue['fixedVersion']}")

        if not advisories:
            print("Применимых уязвимостей не найдено.")
            continue

        print(f"Уязвимостей: {len(advisories)}")
        for advisory in advisories:
            identifier = advisory.get("id", "идентификатор не указан")
            title = advisory.get("title", "Без названия")
            print(f"- {identifier}: {title}")

            description = advisory.get("description")
            if description:
                print(f"  Описание: {description}")

            match = advisory.get("match")
            if match:
                print(f"  Совпадение: {match}")

            references = advisory.get("references", []) or []
            for reference in references:
                if isinstance(reference, str):
                    print(f"  Ссылка: {reference}")
                elif isinstance(reference, dict):
                    link = reference.get("url") or reference.get("href")
                    if link:
                        print(f"  Ссылка: {link}")


create_visualization(
    program_dir / "virustotal_report.json",
    vulners_report_path,
    program_dir / "security_reports.png",
)


suricata_log_path = Path(r".\SuricataLogs\fast.log")
if suricata_log_path.is_file():
    suricata_report = build_suricata_report(suricata_log_path)
    suricata_report_path = program_dir / "suricata_report.json"
    suricata_report_path.write_text(
        json.dumps(suricata_report, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(f"\nJSON-отчёт Suricata сохранён: {suricata_report_path}")
    suricata_visualizer = SuricataReportVisualizer()
    suricata_png_path = suricata_visualizer.create_png(
        suricata_report_path,
        program_dir / "suricata_report.png",
    )
    print(f"PNG-визуализация Suricata сохранена: {suricata_png_path}")
else:
    print(f"\nЛог Suricata не найден: {suricata_log_path.resolve()}")
