import json
import os
from datetime import datetime

LOG_FILE = "logs/alerts.json"


def log_alert(alert):

    os.makedirs("logs", exist_ok=True)

    entry = {
        "time": str(datetime.now()),
        "alert": alert
    }

    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")
