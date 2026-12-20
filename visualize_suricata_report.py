import json
from pathlib import Path
import textwrap

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd


class SuricataReportVisualizer:

    def create_png(self, report_path: Path, output_path: Path | None = None) -> Path:
        report_path = Path(report_path)
        output_path = Path(output_path) if output_path else report_path.with_name(
            "suricata_report.png"
        )

        with report_path.open("r", encoding="utf-8") as report_file:
            report = json.load(report_file)

        summary = report.get("summary", {})
        priorities = summary.get("by_priority", {}) or {}
        signatures = summary.get("top_signatures", []) or []
        alerts = report.get("alerts", []) or []
        priorities_df = pd.DataFrame(
            [{"Приоритет": str(priority), "Оповещений": count}
             for priority, count in priorities.items()]
        )
        signatures_df = pd.DataFrame(signatures)
        alerts_df = pd.DataFrame(alerts)

        plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})
        fig = plt.figure(figsize=(12, 8.5))
        grid = fig.add_gridspec(2, 2, height_ratios=[2.2, 2], width_ratios=[1, 2])
        priority_ax = fig.add_subplot(grid[0, 0])
        signature_ax = fig.add_subplot(grid[0, 1])
        details_ax = fig.add_subplot(grid[1, :])
        total = summary.get("alert_count", 0)
        unparsed = summary.get("unparsed_nonempty_lines", 0)
        fig.suptitle(
            f"Suricata fast.log · {total} оповещений · не распознано строк: {unparsed}",
            fontsize=15,
            fontweight="bold",
        )

        if priorities_df.empty:
            priority_ax.text(
                0.5, 0.5, "Нет оповещений", ha="center", va="center", transform=priority_ax.transAxes
            )
            priority_ax.set_axis_off()
        else:
            priority_ax.bar(
                priorities_df["Приоритет"],
                priorities_df["Оповещений"],
                color="#d47a32",
            )
            priority_ax.set_title("Оповещения по приоритету")
            priority_ax.set_xlabel("Приоритет (1 — выше)")
            priority_ax.set_ylabel("Количество")
            priority_ax.grid(axis="y", alpha=0.2)
            priority_ax.set_axisbelow(True)

        if signatures_df.empty:
            signature_ax.text(
                0.5, 0.5, "Нет данных о сигнатурах", ha="center", va="center",
                transform=signature_ax.transAxes,
            )
            signature_ax.set_axis_off()
        else:
            signatures_df = signatures_df.sort_values("count", ascending=True)
            signature_ax.barh(
                signatures_df["signature"],
                signatures_df["count"],
                color="#3978a8",
            )
            signature_ax.set_title("Частые сигнатуры (до 10)")
            signature_ax.set_xlabel("Количество")
            signature_ax.grid(axis="x", alpha=0.2)
            signature_ax.set_axisbelow(True)

        details_ax.set_title("Описание угроз и срабатываний", loc="left", pad=8)
        details_ax.axis("off")
        if alerts_df.empty:
            details_ax.text(
                0.01, 0.95, "В логе нет разобранных оповещений.",
                va="top", ha="left", transform=details_ax.transAxes,
            )
        else:
            grouped_alerts = {}
            for alert in alerts:
                signature_data = alert.get("signature", {})
                signature = (
                    f"{signature_data.get('gid', '?')}:{signature_data.get('sid', '?')}:{signature_data.get('rev', '?')}"
                )
                item = grouped_alerts.setdefault(
                    signature,
                    {
                        "message": alert.get("message") or "Описание отсутствует",
                        "classification": alert.get("classification"),
                        "priority": alert.get("priority"),
                        "count": 0,
                    },
                )
                item["count"] += 1

            description_lines = []
            top_alerts = sorted(
                grouped_alerts.items(), key=lambda item: item[1]["count"], reverse=True
            )[:6]
            for signature, item in top_alerts:
                priority = (
                    f"приоритет {item['priority']}" if item["priority"] is not None
                    else "приоритет не указан"
                )
                classification = item["classification"] or "классификация не указана"
                line = (
                    f"• {item['message']} — сигнатура {signature}; {priority}; "
                    f"класс: {classification}; событий: {item['count']}"
                )
                description_lines.append(textwrap.fill(line, width=118, subsequent_indent="  "))

            if len(grouped_alerts) > len(top_alerts):
                description_lines.append(
                    f"…ещё {len(grouped_alerts) - len(top_alerts)} уникальных сигнатур в JSON-отчёте."
                )
            details_ax.text(
                0.01,
                0.96,
                "\n\n".join(description_lines),
                va="top",
                ha="left",
                transform=details_ax.transAxes,
                fontsize=9,
                wrap=True,
            )

        fig.tight_layout(rect=(0, 0, 1, 0.92))
        output_path.parent.mkdir(parents=True, exist_ok=True)
        fig.savefig(output_path, dpi=180, bbox_inches="tight")
        plt.close(fig)
        return output_path.resolve()
