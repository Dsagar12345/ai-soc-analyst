"""What happens to an alert: it is closed if there is a good reason for it. Otherwise a person gets a report."""
import time

from .explain import covers, reasons
from .investigate import investigate


def handle(alert, events, company, report=True, **options):
    start = time.time()
    tried = reasons(alert, events, company)
    for reason in tried:
        if reason["problems"]:
            continue
        reason["covered"] = covers(reason, alert, events, company, **options)
        reason["problems"] = [f"it does not cover this: {thing}" for thing, answer in reason["covered"].items() if not answer["covered"]]
        if not reason["problems"]:
            return {"alert": alert, "closed_by": reason["source"], "reasons": tried, "seconds": time.time() - start}
    report, questions = investigate(alert, tried, company, events, **options) if report else ({}, [])
    return {"alert": alert, "closed_by": None, "reasons": tried, "report": report, "questions": questions, "seconds": time.time() - start}
