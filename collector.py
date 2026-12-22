# collector.py
import json
import os
import requests


def load_suricata_logs(path="logs/suricata.log"):
    """Читает логи Suricata. Каждая строка -> событие с src_ip и alert."""
    events = []
    if not os.path.exists(path):
        print(f"[!] Лог не найден: {path}")
        return events
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            parts = line.strip().split()
            if len(parts) >= 4:
                events.append({
                    "timestamp": parts[0],
                    "src_ip": parts[1],
                    "dest_ip": parts[2],
                    "alert": " ".join(parts[3:])
                })
    return events


def check_virustotal(ip, api_key):
    if not api_key:
        return None
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": api_key}
    try:
        r = requests.get(url, headers=headers, timeout=15)
        if r.status_code == 200:
            return r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return None
    except requests.RequestException:
        return None

def search_vulners(cve, api_key):
    if not api_key:
        return None
    url = "https://vulners.com/api/v3/search/lucene/"
    headers = {"key": api_key}
    payload = {"query": f"cvelist:{cve}"}
    try:
        r = requests.post(url, json=payload, headers=headers, timeout=15)
        if r.status_code == 200:
            results = r.json().get("data", {}).get("search", [])
            if results:
                return results[0].get("_source", {}).get("cvss", {}).get("score")
        return None
    except requests.RequestException:
        return None