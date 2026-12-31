"""What people have decided about earlier alerts, and what follows from it.

The program gets more careful by itself. After one "it is an attack", nothing explains the alerts of this computer
anymore. It only gets less careful if a person wants that, and only for the same again, with nothing new in it.
The decisions of the AI never count here, and neither does anything that an attacker has written.
"""
import pathlib
import re
import secrets
import threading
from calendar import day_name
from datetime import date, datetime, timedelta

from . import explain, files, network

SAMPLE = 10             # one of so many alerts goes to a person, although the same was harmless before. Otherwise nobody would notice a mistake
RARE = 0.05             # if more of the alerts of one kind were attacks, it isn't enough that the same was harmless before
AGAIN = timedelta(days=90)      # after that, somebody should look at it again
YEAR = timedelta(days=365)
EARLY, LATE = timedelta(minutes=30), timedelta(minutes=60)      # a job that is planned for 02:00 can begin a bit earlier, or have to wait
LOCK = threading.Lock()


def the_day(when):
    """19 January"""
    when = datetime.fromisoformat(str(when))
    return f"{when.day} {when:%B}"


def things(alert, events):
    """Everything that a person has judged. If there is more the next time, they have to judge it again."""
    if alert.get("sensor") != "network":
        return [*filter(None, alert["account"].lower().split(", ")), *explain.statements(alert, events)]
    return [*alert["targets"], *([] if alert["kind"] in ("scan", "slow scan", "spread", "upload") else [f"port {alert['port']}"]), *alert["weaknesses"], *alert["unnumbered"]]


def from_outside(alert):
    return alert.get("sensor") == "network" and not network.ours(alert["src"])


def taken_over(alert, events):
    """The computers and accounts that belong to the attacker now, if this was an attack."""
    if alert.get("sensor") == "network":
        return [alert["src"], *(alert["targets"] if alert["worked"] else [])]
    near = explain.around(alert, events)
    accounts = [] if alert["rule"] == "Password spraying" else [*alert["account"].lower().split(", "), *(event.member for event in near)]
    return [alert["src"], *dict.fromkeys(filter(None, accounts))]


class Learned:
    """All decisions of people, by the name of the alert. Without a file, it starts with none and forgets them in the end."""

    def __init__(self, company=None, file=None):
        self.company, self.file = company, file and pathlib.Path(file)
        self.decisions = self.saved()

    def saved(self):
        return files.read(self.file) if self.file and self.file.exists() else {}

    def who(self, alert):
        """Who has to do it again. A service on the internet is harmless for every PC, or for none, but a server has no business there."""
        if alert.get("kind") in ("control", "beacon") and self.company and alert["src"] in self.company.computers:
            return "a server" if self.company.computers[alert["src"]][0] in self.company.machines else "a PC"
        return alert["src"]

    def what(self, alert):
        """What happened, in one sentence that also says who it was."""
        if alert.get("sensor") == "network":
            return self.names(alert["detail"])
        name, detail = self.company.computers.get(alert["src"], (alert["src"],))[0] if self.company else alert["src"], alert["detail"]
        if not re.match(r"[A-Z]\w* [A-Z]", detail):         # "Asked for tickets", but not "Nikhil Kulkarni was added"
            detail = detail[:1].lower() + detail[1:]
        return f"{name}{', as ' + alert['account'] if alert['account'] and ',' not in alert['account'] else ''}: {detail}"

    # What a person says

    def change(self, name, **more):
        """Several people can decide at the same time, so this always starts from what is in the file now."""
        with LOCK:
            self.decisions = self.saved() if self.file else self.decisions
            self.decisions[name] = self.decisions.get(name, {}) | more
            if self.file:
                files.write(self.file, self.decisions)
        return self.decisions[name]

    def decide(self, name, alert, events, says, note, now):
        """Remembers what this alert was about, exactly as the person has seen it."""
        if says == "attack":
            for other, decision in self.decisions.items():
                if decision["again"] and other != name and self.like(decision, alert) and not self.new(decision, alert, events):
                    self.change(other, again=None, over=f"On {the_day(now)}, the same was an attack.")
        return self.change(name, at=f"{now:%Y-%m-%d %H:%M}", when=alert["first_seen"], says=says, note=note, rule=alert["rule"], outside=from_outside(alert), src=alert["src"], who=self.who(alert), what=self.what(alert),
                           things=things(alert, events), times=alert.get("times", 1), urgent=alert.get("urgent", 0), taken_over=taken_over(alert, events) if says == "attack" else [], clean=[],
                           again=None, over=None, understood=None)

    def close_the_same(self, name, until, weekdays=(), hours=()):
        """From now on, the same is closed. Nothing but a click of a person calls this."""
        return self.change(name, again={"until": str(until), "weekdays": list(weekdays), "hours": [list(one) for one in hours]}, over=None)

    def forget(self, name, now):
        return self.change(name, again=None, over=f"Somebody switched it off on {the_day(now)}.")

    def is_clean(self, who):
        """The attacker is gone from this computer, or an account has a new password."""
        for name, decision in list(self.decisions.items()):
            if who in decision["taken_over"] and who not in decision["clean"]:
                self.change(name, clean=[*decision["clean"], who])

    # What follows from it

    def like(self, decision, alert):
        """Whether an alert is of the same kind, and about the same computer. It can still have something new in it."""
        return (decision["rule"], decision["who"]) == (alert["rule"], self.who(alert))

    def names(self, text):
        return network.called(text, self.company) if self.company else text

    def new(self, decision, alert, events):
        """What is different this time. Nothing, if it is the same again."""
        more = [thing for thing in things(alert, events) if thing not in decision["things"]]
        found = [f"this is new: {self.names(', '.join(more[:3]))}{f' and {len(more) - 3} more' if len(more) > 3 else ''}"] if more else []
        times = alert.get("times", 1)
        if alert.get("kind") not in ("control", "beacon") and times >= 10 * decision["times"]:          # regular calls only add up
            found.append(f"it was {decision['times']:,} times then, and {times:,} times now")
        if alert.get("urgent", 0) > decision["urgent"]:
            found.append("it is more urgent than then")
        return found

    def reasons(self, alert, events):
        """The same was harmless before: once for each decision that a person wants to be repeated."""
        attacks, every = self.share(alert)
        found = []
        for name, decision in self.decisions.items():
            if not decision["again"] or not self.like(decision, alert):
                continue
            problems = self.new(decision, alert, events) + not_then(decision["again"], datetime.fromisoformat(alert["first_seen"]))
            if alert.get("worked"):
                problems.append("the attack worked, whatever the reason was")
            if attacks > RARE * every:
                problems.append(f"{attacks} of {every} alerts of this kind were attacks, so it isn't enough that the same was harmless before")
            found.append({"source": f"the decision of {the_day(decision['at'])}", "text": decision["note"] or "It is harmless.", "problems": problems, "how": "the same", "decision": name})
        return found

    def share(self, alert):
        """How many alerts of this kind people have judged in the last year, and how many of them were attacks."""
        same = [decision["says"] for decision in self.decisions.values() if (decision["rule"], decision["outside"]) == (alert["rule"], from_outside(alert))
                and abs(datetime.fromisoformat(alert["first_seen"]) - datetime.fromisoformat(decision["when"])) < YEAR]
        return same.count("attack"), len(same)

    def doubts(self, alert, reason):
        """Why nothing explains the alerts of this computer or account anymore, whatever is written down about it."""
        if reason.get("how") == "not there":                # then it doesn't matter who tries it
            return []
        here = {alert["src"], *alert["account"].lower().split(", ")}
        return list(dict.fromkeys(f"on {the_day(decision['at'])}, somebody found out that {self.names(who)} {'attacks' if decision['outside'] else 'belongs to an attacker'}"
                                  for decision in self.decisions.values() for who in decision["taken_over"] if who in here and who not in decision["clean"]))

    def trouble(self):
        """{computer or account: since when it belongs to an attacker}"""
        found = {}
        for decision in self.decisions.values():
            for who in decision["taken_over"]:
                if who not in decision["clean"]:
                    found[who] = min(decision["at"], found.get(who, decision["at"]))
        return found

    def before(self, name, alert):
        """Earlier decisions about the same computers or accounts, the newest first."""
        here = {alert["src"], *alert.get("targets", [])[:3], *filter(None, alert["account"].lower().split(", "))}
        found = [(other, decision) for other, decision in self.decisions.items() if other != name and here & {decision["src"], *decision["things"], *decision["taken_over"]}]
        return sorted(found, key=lambda one: one[1]["when"], reverse=True)

    def covers(self, reason, alert, events):
        """Code has compared everything already, so this only says it in words."""
        same = f"It is the same as in the alert of {the_day(self.decisions[reason['decision']]['when'])}, and nothing is new."
        what = [network.statement(alert, self.company)] if alert.get("sensor") == "network" else explain.statements(alert, events) or [alert["detail"]]
        return dict.fromkeys(what, {"quote": reason["text"], "because": same, "covered": True})

    @staticmethod
    def sample():
        """Nobody can guess which alert this will be, and an attacker neither."""
        return secrets.randbelow(SAMPLE) == 0


def not_then(again, when):
    """Why the person didn't mean this day or this time."""
    if when.date() > date.fromisoformat(again["until"]):
        return [f"it was only until {the_day(again['until'])}"]
    if not again["hours"]:
        days = [when.weekday()]
    else:
        days = [day for first, last in again["hours"] for day in began(first, last, when)]
        if not days:
            return ["it was only about " + " and ".join(first if first == last else f"{first} to {last}" for first, last in again["hours"])]
    if again["weekdays"] and not any(day_name[day] in again["weekdays"] for day in days):
        return ["it was only about " + " and ".join(f"{day}s" for day in again["weekdays"])]
    return []


def began(first, last, when):
    """On which day of the week a time like 22:00 to 06:00 has begun, if it is going on."""
    for days_ago in (-1, 0, 1):          # a job that is planned for midnight can begin the evening before
        begin, end = (datetime.combine(when.date() - timedelta(days_ago), datetime.strptime(clock, "%H:%M").time()) for clock in (first, last))
        if first == last:
            begin, end = begin - EARLY, end + LATE
        elif end < begin:
            end += timedelta(days=1)
        if begin - EARLY / 2 <= when <= end + EARLY / 2:
            yield (when.date() - timedelta(days_ago)).weekday()
