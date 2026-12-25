"""Works on the alerts of a running lab: github.com/Dsagar12345/ad-attack-detection-lab.

    python -m analyst.watch --lab ../ad-attack-detection-lab

Every new alert gets a file in the folder "alerts". To see them, start the page with
python -m analyst.page --alerts alerts
"""
import argparse
import base64
import json
import pathlib
import re
import ssl
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta

from . import logs, model
from .company import Company
from .work import handle

SPLUNK = "https://127.0.0.1:8089"

# Splunk makes its own certificate, which nobody can check. It never leaves this computer.
context = ssl.create_default_context()
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE
local = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))


def search(spl, password, earliest="-24h", latest="now"):
    """Asks Splunk a question and returns the rows of the answer."""
    form = {"search": "search " + spl, "earliest_time": earliest, "latest_time": latest, "output_mode": "json", "preview": "false"}
    login = base64.b64encode(f"admin:{password}".encode()).decode()
    request = urllib.request.Request(SPLUNK + "/services/search/v2/jobs/export", urllib.parse.urlencode(form).encode(), {"Authorization": "Basic " + login})
    with local.open(request, timeout=120) as answer:
        return [row["result"] for row in map(json.loads, answer.read().decode().splitlines()) if "result" in row]


def new_alerts(password, folder):
    """The alerts of the last day that have no file yet, the oldest first."""
    for row in reversed(search("index=alerts sourcetype=lab:alert | eval raised=_time | table raised _raw", password)):
        alert = json.loads(row["_raw"])
        first, raised = (datetime.fromtimestamp(float(when)) for when in (alert["first_seen"], row["raised"]))
        file = folder / (re.sub(r"[^a-z0-9.]+", "-", f"{first:%Y-%m-%d-%H%M%S}-{alert['rule']}-{alert['src']}".lower()) + ".json")
        if not file.exists():
            yield file, alert | {"first_seen": str(first), "last_seen": str(raised)}


def events_around(alert, password):
    """What the domain controller saw, from ten minutes before the alert to a minute after it."""
    first, last = (datetime.fromisoformat(alert[key]) for key in ("first_seen", "last_seen"))
    rows = search("index=windows sourcetype=XmlWinEventLog | table _raw", password,
                  f"{(first - timedelta(minutes=10)).timestamp():.0f}", f"{(last + timedelta(minutes=1)).timestamp():.0f}")
    from_utc = first.astimezone().utcoffset()          # Windows writes its logs in UTC
    return logs.read(logs.records("\n".join(row["_raw"] for row in rows), from_utc))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--lab", type=pathlib.Path, default=pathlib.Path("../ad-attack-detection-lab"), help="the folder of the lab")
    parser.add_argument("--alerts", type=pathlib.Path, default=pathlib.Path("alerts"))
    parser.add_argument("--once", action="store_true", help="work on the alerts that are there, then stop")
    args = parser.parse_args()
    password = re.search(r"^SPLUNK_PASSWORD=(.*)$", (args.lab / ".env").read_text(encoding="utf-8"), re.M)[1].strip()
    args.alerts.mkdir(exist_ok=True)
    print("Waiting for alerts. Press Ctrl+C to stop.")
    while True:
        for file, alert in new_alerts(password, args.alerts):
            print(f"{alert['rule']} from {alert['src']} ...", end=" ", flush=True)
            events = events_around(alert, password)
            try:
                result = handle(alert, events, Company())
            except OSError as error:
                print(f"Ollama doesn't answer ({error}). Trying again later.")
                break
            result |= {"model": model.MODEL, "events": [vars(event) for event in events if event.address == alert["src"]]}
            file.write_text(json.dumps(result, indent=1, ensure_ascii=False, default=str), encoding="utf-8")
            print(f"closed, because {result['closed_by']} explains it" if result["closed_by"] else "for a person")
        if args.once:
            break
        time.sleep(20)
