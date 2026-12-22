# analyzer.py
import pandas as pd
from collector import load_suricata_logs, check_virustotal, search_vulners
from config import CVSS_THRESHOLD, FREQUENT_THRESHOLD, IPS_TO_CHECK, VT_API_KEY, VULNERS_API_KEY


def analyze_logs(events):
    """Частые события от одного IP -> подозрительные. Порог: FREQUENT_THRESHOLD."""
    if not events:
        return pd.DataFrame()
    df = pd.DataFrame(events)
    counts = df.groupby("src_ip").size().reset_index(name="count")
    return counts[counts["count"] >= FREQUENT_THRESHOLD]


def check_vt_ips():
    threats = []
    for ip in IPS_TO_CHECK:
        stats = check_virustotal(ip, VT_API_KEY)
        if stats and stats.get("malicious", 0) > 0:
            threats.append({"source": "VirusTotal", "indicator": ip, "score": stats["malicious"]})
    return threats


def check_vuln_example():
    """CVE-2021-44228 (Log4Shell). С ключом — реальный CVSS, без — демо 10.0."""
    if not VULNERS_API_KEY:
        return {"source": "Vulners ", "indicator": "CVE-2021-44228", "score": 10.0}
    score = search_vulners("CVE-2021-44228", VULNERS_API_KEY)
    if score is not None and score >= CVSS_THRESHOLD:
        return {"source": "Vulners", "indicator": "CVE-2021-44228", "score": score}
    return None


def react(threat):
    """Имитация реагирования: блокировка IP + уведомление в Telegram."""
    indicator = threat.get("indicator", "unknown")
    print(f"[!] УГРОЗА НАЙДЕНА: {threat.get('source')} — {indicator} (балл: {threat.get('score')})")
    print(f"    [+] Событие: IP {indicator} заблокирован на межсетевом экране.")
    print(f"    [+] Уведомление: уведомление отправлено в Telegram администратору.")


def run():
    print("=== Cбор данных ===")
    events = load_suricata_logs()
    print(f"Загружено событий Suricata: {len(events)}")

    print("\n=== Анализ ===")
    log_threats = analyze_logs(events)
    vt_threats = check_vt_ips()
    vuln_threat = check_vuln_example()

    all_threats = []

    if not log_threats.empty:
        for _, row in log_threats.iterrows():
            t = {"source": "Suricata", "indicator": row["src_ip"], "score": int(row["count"])}
            all_threats.append(t)
            react(t)

    for t in vt_threats:
        all_threats.append(t)
        react(t)

    if vuln_threat:
        all_threats.append(vuln_threat)
        react(vuln_threat)

    if not all_threats:
        print("Угроз не обнаружено.")

    return all_threats