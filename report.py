# report.py
import json
import pandas as pd
import matplotlib.pyplot as plt
from analyzer import run


def save_report(threats, path="report.json"):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(threats, f, ensure_ascii=False, indent=2)
    print(f"Отчёт сохранён: {path} ({len(threats)} записей)")


def save_report_csv(threats, path="report.csv"):
    if not threats:
        print("Нет угроз — CSV не создан.")
        return
    df = pd.DataFrame(threats)[["source", "indicator", "score"]]
    df.to_csv(path, index=False, encoding="utf-8")
    print(f"Отчёт сохранён: {path}")


def plot_threats(threats, path="chart.png"):
    fig, ax = plt.subplots(figsize=(8, 5))
    if threats:
        df = pd.DataFrame(threats)
        ip_rows = df[df["indicator"].astype(str).str.contains(r"\.", na=False)]
        if not ip_rows.empty:
            top = ip_rows.nlargest(5, "score")
            ax.barh(top["indicator"].astype(str), top["score"], color="#d62728")
            ax.set_xlabel("Score (сработки / CVSS)")
            ax.set_title("Топ-5 подозрительных IP")
            plt.tight_layout()
            plt.savefig(path, dpi=120)
            plt.close()
            print(f"График сохранён: {path}")
            return
    ax.text(0.5, 0.5, "Нет данных для графика", ha="center", va="center", fontsize=14)
    ax.set_axis_off()
    plt.savefig(path, dpi=120)
    plt.close()
    print(f"График сохранён : {path}")


if __name__ == "__main__":
    threats = run()
    save_report(threats)
    save_report_csv(threats)
    plot_threats(threats)