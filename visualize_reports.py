import argparse
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd


def load_json(path: Path):
    if not path.exists():
        return None
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def create_visualization(virustotal_path: Path, vulners_path: Path, output_path: Path):
    """Строит PNG по отчётам VirusTotal и Vulners."""
    vt_data = load_json(virustotal_path)
    vulners_data = load_json(vulners_path)

    if vt_data is None and vulners_data is None:
        raise FileNotFoundError("Не найдено ни одного JSON-отчёта VirusTotal или Vulners.")

    rows = []
    if isinstance(vt_data, dict):
        for report in vt_data.values():
            object_info = report.get("object", {})
            summary = report.get("detection_summary", {})
            rows.append(
                {
                    "Объект": object_info.get("value", "не указан"),
                    "Тип": object_info.get("kind", "объект"),
                    "Статус": summary.get("status", "нет данных"),
                    "Вредоносно": summary.get("malicious", 0),
                    "Подозрительно": summary.get("suspicious", 0),
                    "Не обнаружено": summary.get("undetected", 0),
                    "Не поддерживается": summary.get("type_unsupported", 0),
                }
            )
    vt_frame = pd.DataFrame(rows)

    issue_rows = []
    if isinstance(vulners_data, dict):
        for issue in vulners_data.get("issues", []) or []:
            advisories = issue.get("applicableAdvisories", []) or []
            if not advisories:
                issue_rows.append(
                    {
                        "Пакет": issue.get("package", "не указан").split()[0],
                        "Версия": issue.get("version", "не указана"),
                        "Уязвимость": "Применимых уязвимостей нет",
                        "Описание": "",
                    }
                )
            for advisory in advisories:
                issue_rows.append(
                    {
                        "Пакет": issue.get("package", "не указан"),
                        "Версия": issue.get("version", "не указана"),
                        "Уязвимость": advisory.get("id", "идентификатор не указан"),
                        "Описание": advisory.get("title") or advisory.get("description", ""),
                    }
                )
    vulners_frame = pd.DataFrame(issue_rows)

    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})
    fig, (ax, info_ax) = plt.subplots(
        2, 1, figsize=(12, 7.5), gridspec_kw={"height_ratios": [3, 1.6]}
    )
    fig.suptitle("Сводка проверок безопасности", fontsize=16, fontweight="bold", y=0.98)

    if not vt_frame.empty:
        x = range(len(vt_frame))
        width = 0.23
        for offset, column, label, color in [
            (-1.5 * width, "Вредоносно", "Вредоносные вердикты", "#c83d4d"),
            (-0.5 * width, "Подозрительно", "Подозрительные", "#e6a23c"),
            (0.5 * width, "Не обнаружено", "Не обнаружено", "#4b8f72"),
            (1.5 * width, "Не поддерживается", "Тип не поддерживается", "#7a7a7a"),
        ]:
            values = vt_frame[column].fillna(0)
            bars = ax.bar([i + offset for i in x], values, width, label=label, color=color)
            labels = [f"{int(value)}" if value > 0 else "" for value in values]
            ax.bar_label(bars, labels=labels, padding=2, fontsize=8)
        ax.set_xticks(list(x), [f"{r['Тип']}\n{Path(str(r['Объект'])).name}" for _, r in vt_frame.iterrows()])
        ax.set_ylabel("Количество движков")
        dangerous_rows = vt_frame[vt_frame["Статус"] == "dangerous"]
        title = "Результаты VirusTotal"
        if not dangerous_rows.empty:
            dangerous_names = ", ".join(
                f"{Path(str(row['Объект'])).name}: {row['Вредоносно']} вредоносных"
                for _, row in dangerous_rows.iterrows()
            )
            title += f" · опасные объекты: {dangerous_names} вердиктов"
        ax.set_title(title)
        ax.legend(ncols=2, loc="upper right", frameon=False)
        ax.grid(axis="y", alpha=0.2)
        ax.set_axisbelow(True)
    else:
        ax.text(0.5, 0.5, "Отчёт VirusTotal отсутствует", ha="center", va="center")
        ax.set_axis_off()

    info_ax.axis("off")
    if vulners_data is None:
        vulners_text = f"Vulners: файл отчёта не найден\nОжидался: {vulners_path}"
    elif vulners_frame.empty:
        vulners_text = "Vulners: в JSON нет найденных записей об уязвимостях."
    else:
        lines = ["Сведения Vulners:"]
        for _, row in vulners_frame.head(5).iterrows():
            detail = str(row["Описание"]).replace("\n", " ")
            if len(detail) > 130:
                detail = detail[:127] + "..."
            lines.append(f"• {row['Пакет']} {row['Версия']} — {row['Уязвимость']}: {detail}")
        if len(vulners_frame) > 5:
            lines.append(f"…и ещё {len(vulners_frame) - 5} записей; подробности в JSON-отчёте.")
        vulners_text = "\n".join(lines)
    info_ax.text(0.02, 0.95, vulners_text, va="top", ha="left", wrap=True, fontsize=10)

    fig.text(
        0.02,
        0.015,
        "Отсутствие вердиктов не доказывает безопасность. Не поддерживаемые типы не учитываются как чистые.",
        fontsize=8,
        color="#555555",
    )
    fig.tight_layout(rect=(0, 0.04, 1, 0.94))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=180, bbox_inches="tight")
    print(f"Визуализация сохранена: {output_path.resolve()}")
    print(f"Записей VirusTotal: {len(vt_frame)}")
    print(f"Строк Vulners: {len(vulners_frame)}")
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(
        description="Строит сводную диаграмму по JSON-отчётам VirusTotal и Vulners."
    )
    parser.add_argument(
        "--virustotal",
        type=Path,
        default=Path(r"C:\Users\User\PycharmProjects\PythonProject3\virustotal_report.json"),
        help="Путь к virustotal_report.json",
    )
    parser.add_argument(
        "--vulners",
        type=Path,
        default=Path(r"C:\Users\User\PycharmProjects\PythonProject3\vulners_report.json"),
        help="Путь к vulners_report.json",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).with_name("security_reports.png"),
        help="Куда сохранить PNG-визуализацию",
    )
    args = parser.parse_args()
    create_visualization(args.virustotal, args.vulners, args.output)


if __name__ == "__main__":
    main()
