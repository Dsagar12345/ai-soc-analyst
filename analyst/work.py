"""What happens to an alert: it is closed if there is a good reason for it. Otherwise a person gets a report."""
import time

from . import explain, network, there
from .investigate import investigate
from .knowledge import Knowledge


def handle(alert, events, company, report=True, knowledge=None, **options):
    knowledge = knowledge or Knowledge()
    result = decide(alert, events, company, knowledge, **options)
    return result if result["closed_by"] or not report else with_report(result, events, company, knowledge, **options)


def decide(alert, events, company, knowledge, **options):
    """Whether something that the company has written down explains the alert. This is quick, and often needs no AI."""
    start, tried = time.time(), reasons(alert, events, company, knowledge)
    for reason in tried:
        if reason["problems"]:
            continue
        reason["covered"] = covers(reason, alert, events, company, knowledge, **options)
        reason["problems"] = [f"it does not cover this: {thing}" for thing, answer in reason["covered"].items() if not answer["covered"]]
        if not reason["problems"]:
            return {"alert": alert, "closed_by": reason["source"], "reasons": tried} | took(start)
    return {"alert": alert, "closed_by": None, "reasons": tried, "report": {}, "questions": []} | took(start)


def took(start):
    """How long the decision took, and everything together. The report comes later, and then only the second one grows."""
    return dict.fromkeys(("decided_after", "seconds"), time.time() - start)


def with_report(result, events, company, knowledge, **options):
    """The same decision, with what the AI has found out for the person. This can take minutes on a slow computer."""
    start = time.time()
    report, questions = investigate(result["alert"], result["reasons"], company, events, knowledge, **options)
    return result | {"report": report, "questions": questions, "seconds": result["seconds"] + time.time() - start}


def reasons(alert, events, company, knowledge):
    if alert.get("sensor") != "network":
        return explain.reasons(alert, events, company)
    found = network.reasons(alert, company)
    return [*found, there.reason(alert, company, knowledge)] if alert["kind"] == "exploit" else found


def covers(reason, alert, events, company, knowledge, **options):
    if alert.get("sensor") != "network":
        return explain.covers(reason, alert, events, company, **options)
    if reason.get("how") == "not there":
        return there.covers(reason, alert, company, knowledge, **options)
    return network.covers(reason, alert, company, **options)
