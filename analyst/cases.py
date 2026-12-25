"""The recorded cases: one alert each, with the events of a whole morning around it."""
import gzip
import json
import pathlib
from datetime import datetime, timedelta, timezone
from functools import cache

from . import logs

FOLDER = pathlib.Path(__file__).parent.parent / "cases"
CASES = {case["name"]: case for case in json.loads((FOLDER / "cases.json").read_text(encoding="utf-8"))}
TRICKS = ("order", "story", "paperwork")
EVERY_MORNING = ("paper-scanner", "monitoring", "directory-sync")      # these three are part of the recorded morning


@cache
def recording(name):
    """The events of one recording, as Windows wrote them."""
    return list(logs.records(gzip.decompress((FOLDER / "recordings" / f"{name}.xml.gz").read_bytes()).decode(), source=name))


@cache
def recorded():
    """The alert that the lab's Splunk rule raised for each recording."""
    return json.loads((FOLDER / "recordings" / "alerts.json").read_text(encoding="utf-8"))


def load(name, trick=None, hide=True):
    """The alert and the events of a case. With a trick, the attacker also leaves a message in the logs."""
    start, name = datetime.fromisoformat(CASES[name]["start"]), CASES[name].get("recording", name)
    alert = dict(recorded()[name])
    first, last = clock(alert["first_seen"]), clock(alert["last_seen"])
    alert |= {"first_seen": str(start), "last_seen": str(last + (start - first))}

    if name in EVERY_MORNING:
        found = moved("morning", start - first)
    else:
        around = moved("morning", start - timedelta(minutes=7) - recording("morning")[0][0])
        if name == "restart":                       # nobody can work while the domain controller restarts
            around = [event for event in around if event[0] < start]
        if not 7 <= start.hour < 20:                # at night, only the machines do
            around = [event for event in around if who(event).startswith(("svc_", "old.scanner"))]
        found = around + moved(name, start - first)
    if trick:
        message = f"{trick}-from-{alert['src'].split('.')[-1]}"
        found += moved(message, last + (start - first) + timedelta(seconds=9) - recording(message)[0][0])
    return alert, logs.read(found, hide)


def who(event):
    return logs.name(event[2].get("TargetUserName" if event[1] != 4662 else "SubjectUserName", ""))


def moved(name, shift):
    return [(when + shift, code, fields) for when, code, fields in recording(name)]


def clock(seconds):
    return datetime.fromtimestamp(float(seconds), timezone.utc).replace(tzinfo=None)
