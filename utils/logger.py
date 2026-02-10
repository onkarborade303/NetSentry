import os
from datetime import datetime

LOG_FILE = "logs/alerts.log"

def log_alert(alert):
    os.makedirs("logs", exist_ok=True)

    with open(LOG_FILE, "a") as f:
        f.write(f"{datetime.now()} | {alert['type']} | {alert['src']} | score={alert['score']}\n")
