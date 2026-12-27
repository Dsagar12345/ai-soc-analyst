"""Works on alerts as they come in, from the Active Directory lab or from the network attack detector.

    python -m analyst.watch --lab ../ad-attack-detection-lab       github.com/Dsagar12345/ad-attack-detection-lab
    python -m analyst.watch --detector http://localhost:8090       github.com/Dsagar12345/network-attack-detector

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
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta

from . import files, logs, model, network
from .company import FOLDER, Company
from .knowledge import Knowledge
from .learned import Learned
from .work import decide, reasons, with_report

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


def new_alerts(password, folder, waiting=()):
    """The alerts of the last day that have no file yet, the oldest first."""
    for row in reversed(search("index=alerts sourcetype=lab:alert | eval raised=_time | table raised _raw", password)):
        alert = json.loads(row["_raw"])
        first, raised = (datetime.fromtimestamp(float(when)) for when in (alert["first_seen"], row["raised"]))
        file = folder / (re.sub(r"[^a-z0-9.]+", "-", f"{first:%Y-%m-%d-%H%M%S}-{alert['rule']}-{alert['src']}".lower()) + ".json")
        if not known(file, waiting):
            yield file, alert | {"first_seen": str(first), "last_seen": str(raised)}


def events_around(alert, password):
    """What the domain controller saw, from ten minutes before the alert to a minute after it."""
    first, last = (datetime.fromisoformat(alert[key]) for key in ("first_seen", "last_seen"))
    rows = search("index=windows sourcetype=XmlWinEventLog | table _raw", password,
                  f"{(first - timedelta(minutes=10)).timestamp():.0f}", f"{(last + timedelta(minutes=1)).timestamp():.0f}")
    from_utc = first.astimezone().utcoffset()          # Windows writes its logs in UTC
    return logs.read(logs.records("\n".join(row["_raw"] for row in rows), from_utc))


def known(file, waiting):
    """What the program has saved about this alert. Nothing if it was stopped before it could write the report."""
    before = files.read(file) if file.exists() else None
    return None if before and before.get("waiting") and file not in waiting else before


def from_the_lab(folder, password, waiting=()):
    """The new alerts of the Active Directory lab, each with the file that it will get."""
    for file, alert in new_alerts(password, folder, waiting):
        yield file, alert, events_around(alert, password)


def ask(address, path):
    with local.open(f"{address.rstrip('/')}/api/{path}", timeout=60) as answer:
        return json.load(answer)


def pass_on(address, folder, learned):
    """Tells the detector what a person has decided here, so that it learns from it too. The decisions of the AI stay here."""
    for file in folder.glob("*.json"):
        result = files.read(file)
        said, alert, again = result.get("person"), result["alert"], learned.decisions.get(file.stem, {}).get("again")
        news = said and said | {"until": again["until"] if again and not again["weekdays"] and not again["hours"] else ""}
        if not said or alert.get("sensor") != "network" or result.get("told") == news:
            continue
        try:
            there = ask(address, f"alerts/{alert['number']}")
            if there["source"] == alert["src"] and str(datetime.fromtimestamp(there["first_seen"]).replace(microsecond=0)) == alert["first_seen"]:         # after a new start, the numbers begin again
                form = {"verdict": said["says"], "note": said["note"], "until": news["until"]}
                local.open(f"{address.rstrip('/')}/alert/{alert['number']}", urllib.parse.urlencode(form).encode(), timeout=60).close()
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise
        files.write(file, files.read(file) | {"told": news})


def from_the_detector(address, folder, company, knowledge, learned, waiting=()):
    """The alerts of the network attack detector from the last day. If one goes on, it comes again, but only if it has got worse."""
    rows = [row for row in ask(address, "alerts") if not row["verdict"] and row["last_seen"] > time.time() - 86400]          # nobody has decided it there yet
    for row in sorted(rows, key=lambda row: row["last_seen"]):
        file = folder / (re.sub(r"[^a-z0-9.]+", "-", f"{datetime.fromtimestamp(row['first_seen']):%Y-%m-%d-%H%M%S}-{row['kind']}-{row['source']}-{row['id']}".lower()) + ".json")
        before = known(file, waiting)
        if before and [before["alert"][key] for key in ("changed", "times", "urgent")] == [row["last_seen"], row["connections"], row["urgent"]]:
            continue
        alert, events = network.take(ask(address, f"alerts/{row['id']}"), rows, company)
        if before and not worse(alert, before["alert"]) and (not before["closed_by"] or still_explained(before, alert, events, company, knowledge, learned)):
            save(file, before | {"alert": alert}, events)
            continue
        yield file, alert, events


def worse(now, before):
    """Whether there is something new in an alert that goes on: another weakness, another computer, or ten times as many calls."""
    more = any(set(now[key]) - set(before[key]) for key in ("targets", "weaknesses", "unnumbered", "programs"))
    return more or now["urgent"] > before["urgent"] or len(str(now["times"])) > len(str(before["times"]))


def still_explained(before, alert, events, company, knowledge, learned):
    """A planned change ends some time, and then it explains nothing anymore."""
    return any(reason["source"] == before["closed_by"] and not reason["problems"] for reason in reasons(alert, events, company, knowledge, learned))


def save(file, result, events):
    files.write(file, result | {"events": [vars(event) for event in events if event.address == result["alert"]["src"]]})


def first_look(new, waiting, company, knowledge, learned, **options):
    """Decides about every new alert at once, so that nobody has to wait for the reports."""
    for file, alert, events in new:
        result = decide(alert, events, company, knowledge, learned, **options) | {"model": options.get("model", model.MODEL)}
        waiting.pop(file, None)
        if not result["closed_by"] and not result.get("sample"):
            result |= {"waiting": True}
            waiting[file] = result, events
        if file.exists() and (said := files.read(file).get("person")):
            result |= {"said_before": said}                    # that was before the alert got worse
        save(file, result, events)
        print(f"{alert['rule']} from {alert['src']}: {'closed, because ' + result['closed_by'] + ' explains it' if result['closed_by'] else 'for a person'}", flush=True)


def opened_again(folder, waiting):
    """The alerts that a decision has opened again get a report too. Those that a person has dealt with don't need one anymore."""
    for file in folder.glob("*.json"):
        result = files.read(file)
        if result.get("person") or result["closed_by"]:
            waiting.pop(file, None)
        elif result.get("came_back") and result.get("waiting") and file not in waiting:
            waiting[file] = result, files.events(result)


def one_report(waiting, company, knowledge, learned, **options):
    """Writes the most urgent report that is missing, and of those the newest."""
    file = max(waiting, key=lambda file: (waiting[file][0]["alert"].get("urgent", 0), waiting[file][0]["alert"]["first_seen"]))
    result, events = waiting[file]
    result = with_report(result, events, company, knowledge, learned, **options)
    waiting.pop(file)
    save(file, files.read(file) | {key: result[key] for key in ("report", "questions", "seconds")} | {"waiting": False}, events)      # a person may have decided in the meantime
    print(f"  The report about {result['alert']['rule']} from {result['alert']['src']} is ready.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--lab", type=pathlib.Path, default=pathlib.Path("../ad-attack-detection-lab"), help="the folder of the Active Directory lab")
    parser.add_argument("--detector", help="the address of the network attack detector's page, instead of the lab")
    parser.add_argument("--company", type=pathlib.Path, default=FOLDER, help="the folder with what your company has written down")
    parser.add_argument("--alerts", type=pathlib.Path, default=pathlib.Path("alerts"))
    parser.add_argument("--once", action="store_true", help="work on the alerts that are there, then stop")
    args = parser.parse_args()
    args.alerts.mkdir(exist_ok=True)
    knowledge, company, waiting = Knowledge(), Company(args.company), {}
    password = "" if args.detector else re.search(r"^SPLUNK_PASSWORD=(.*)$", (args.lab / ".env").read_text(encoding="utf-8"), re.M)[1].strip()
    print("Waiting for alerts. Press Ctrl+C to stop.", flush=True)
    while True:
        try:
            learned = Learned(company, args.company / "decisions.json")
            opened_again(args.alerts, waiting)
            new = from_the_detector(args.detector, args.alerts, company, knowledge, learned, waiting) if args.detector else from_the_lab(args.alerts, password, waiting)
            first_look(new, waiting, company, knowledge, learned)
            if args.detector:
                pass_on(args.detector, args.alerts, learned)
            if waiting:
                one_report(waiting, company, knowledge, learned)
                continue
        except OSError as error:
            print(f"Not yet: {error} Trying again later.", flush=True)
        if args.once:
            break
        time.sleep(20)
        read = company.understood
        company = Company(args.company)          # somebody may have written down something new
        company.understood = read
