"""Stories in which a person decides about an alert, and more alerts follow. They show what the program learns from that."""
import json
import pathlib
from datetime import datetime

from . import cases, files
from .company import Company
from .knowledge import Knowledge
from .learned import Learned
from .work import decide, look_again

STORIES = json.loads((cases.FOLDER / "learning.json").read_text(encoding="utf-8"))
SHOWN = "weather-widget", "inventory-on-thursdays", "second-address-of-the-testers", "new-backup-server", "the-scanner-was-hacked"          # on the website


def load(one):
    """The alert and the events of one step in a story."""
    return cases.load(one["like"], start=one["start"], change=one.get("change"))


def nobody(*_, **__):
    raise AssertionError("These stories need no AI.")


def write(folder, readings, stories=SHOWN):
    """Plays some of the stories, and saves the alerts and decisions as the page needs them. "readings" is what an AI has made of the notes."""
    folder, company, knowledge = pathlib.Path(folder), Company(), Knowledge(ask=None)
    learned = Learned(company, folder / "company" / "decisions.json")
    learned.sample = lambda: False
    learned.file.parent.mkdir(parents=True, exist_ok=True)
    for story in stories:
        for number, one in enumerate(step for step in STORIES[story] if not step.get("clean")):          # after that, the AI would have to read what the computer is for
            (alert, events), now, name = load(one), datetime.fromisoformat(one["start"]), f"{story}-{number + 1}"
            result = decide(alert, events, company, knowledge, learned, chat=nobody) | {"model": "Code alone", "why": one["why"], "events": [vars(event) for event in events if event.address == alert["src"]]}
            if one.get("says"):
                learned.decide(name, alert, events, one["says"], one["note"], now)
                result |= {"person": {"says": one["says"], "note": one["note"], "at": one["start"]}}
                if said := readings.get(one["note"]):
                    learned.change(name, understood=said)
                    if said["close"]:
                        learned.close_the_same(name, said["until"], said["weekdays"], said["hours"])
            files.write(folder / f"{name}.json", result)
            if one.get("says"):
                look_again(list(folder.glob("*.json")), learned, now)
    return learned
