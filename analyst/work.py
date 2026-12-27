"""What happens to an alert: it is closed if there is a good reason for it. Otherwise a person gets a report."""
import time
from datetime import datetime, timedelta

from . import explain, files, network, there
from .investigate import investigate
from .knowledge import Knowledge
from .learned import Learned

LOOK_BACK = timedelta(days=30)      # after a decision, the program looks at the alerts of so many days again


def handle(alert, events, company, report=True, knowledge=None, learned=None, **options):
    knowledge, learned = knowledge or Knowledge(), learned or Learned(company)
    result = decide(alert, events, company, knowledge, learned, **options)
    return result if result["closed_by"] or not report else with_report(result, events, company, knowledge, learned, **options)


def decide(alert, events, company, knowledge, learned, **options):
    """Whether something that the company has written down explains the alert. This is quick, and often needs no AI."""
    start, tried = time.time(), reasons(alert, events, company, knowledge, learned)
    for reason in tried:
        if reason["problems"]:
            continue
        reason["covered"] = covers(reason, alert, events, company, knowledge, learned, **options)
        reason["problems"] = [f"it does not cover this: {thing}" for thing, answer in reason["covered"].items() if not answer["covered"]]
        if not reason["problems"]:
            sample = reason.get("how") == "the same" and learned.sample()
            return {"alert": alert, "closed_by": None if sample else reason["source"], "reasons": tried} | ({"sample": True} if sample else {}) | took(start)
    return {"alert": alert, "closed_by": None, "reasons": tried, "report": {}, "questions": []} | took(start)


def took(start):
    """How long the decision took, and everything together. The report comes later, and then only the second one grows."""
    return dict.fromkeys(("decided_after", "seconds"), time.time() - start)


def with_report(result, events, company, knowledge, learned, **options):
    """The same decision, with what the AI has found out for the person. This can take minutes on a slow computer."""
    start = time.time()
    report, questions = investigate(result["alert"], result["reasons"], company, events, knowledge, learned, **options)
    return result | {"report": report, "questions": questions, "seconds": result["seconds"] + time.time() - start}


def reasons(alert, events, company, knowledge, learned):
    """Everything that could explain the alert, each with what speaks against it: jobs, planned changes, a weakness that isn't there, and what people have said before."""
    on_the_network = alert.get("sensor") == "network"
    found = network.reasons(alert, company) if on_the_network else explain.reasons(alert, events, company)
    if on_the_network and alert["kind"] == "exploit":
        found = [*found, there.reason(alert, company, knowledge)]
    return [reason | {"problems": reason["problems"] + learned.doubts(alert, reason)} for reason in (*found, *learned.reasons(alert, events))]


def covers(reason, alert, events, company, knowledge, learned, **options):
    if reason.get("how") == "the same":
        return learned.covers(reason, alert, events)
    if alert.get("sensor") != "network":
        return explain.covers(reason, alert, events, company, **options)
    if reason.get("how") == "not there":
        return there.covers(reason, alert, company, knowledge, **options)
    return network.covers(reason, alert, company, **options)


def closing(result):
    """The reason that has closed an alert."""
    return next((reason for reason in result["reasons"] if reason["source"] == result["closed_by"] and not reason["problems"]), None)


def look_again(alerts, learned, near):
    """After a person has decided something: closes what is the same, and opens again what can't be trusted anymore.

    "alerts" are files, and "near" is when the alert happened that the person has decided about.
    """
    closed, opened = [], []
    for file in alerts:
        before = files.read(file)
        alert, events = before["alert"], files.events(before)
        if before.get("person") or before.get("sample") or abs(datetime.fromisoformat(alert["first_seen"]) - near) > LOOK_BACK:
            continue
        if before["closed_by"]:
            reason = closing(before)
            problems = learned.doubts(alert, reason) if reason else []
            if reason and reason.get("how") == "the same" and not learned.decisions.get(reason["decision"], {}).get("again"):
                problems.append("it was switched off")
            if problems:
                reason["problems"] = problems
                files.write(file, before | {"closed_by": None, "came_back": f"{reason['source']} had explained it, but {problems[0]}", "waiting": True, "report": {}, "questions": []})
                opened.append(file)
            continue
        same = [reason | {"problems": reason["problems"] + learned.doubts(alert, reason)} for reason in learned.reasons(alert, events)]
        others = [reason for reason in before["reasons"] if reason.get("how") != "the same"]
        if good := next((reason for reason in same if not reason["problems"]), None):
            good["covered"] = learned.covers(good, alert, events)
            files.write(file, before | {"closed_by": good["source"], "reasons": [*others, *same], "waiting": False})
            closed.append(file)
    return closed, opened
