# config.py
VT_API_KEY = ""          #  ключ VirusTotal, если есть; пусто — пропускаем API
VULNERS_API_KEY = ""     # то же для Vulners

IPS_TO_CHECK = ["8.8.8.8", "1.1.1.1", "185.220.101.34"]

CVSS_THRESHOLD = 7.0     # уязвимость опасна при CVSS >= 7.0
FREQUENT_THRESHOLD = 4   # >= 4 одинаковых событий от одного IP = подозрительно