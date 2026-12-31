"""Reads the alerts of the network attack detector: github.com/Dsagar12345/network-attack-detector.

An attacker chooses what is in a request, and can write a message to the AI there. So the AI only gets to know which
weakness was tried, where, and what the server answered. The words of the attacker are kept apart, for the person.
"""
import ipaddress
import re
from datetime import datetime, timedelta

from . import model
from .explain import TIMES, WARNING, quoted, read, times
from .logs import Event
from .tools import mentions

KINDS = {"exploit": "Attack on a known weakness", "malware": "Known malware", "phishing": "Phishing", "trap": "Dangerous website", "listed": "Known bad address",
         "scan": "Port scan", "web": "Attack on a website", "guessing": "Password guessing", "control": "Remote control", "dos": "Denial of service",
         "slow scan": "Slow port scan", "slow guessing": "Slow password guessing", "beacon": "Regular calls to a stranger", "upload": "Unusual upload", "spread": "Sign-ins at many new computers"}      # as the detector calls them
SEVERAL = "scan", "slow scan", "slow guessing", "beacon", "upload", "spread"           # these can be about many computers
ANSWERS = {"2": "a normal answer, which doesn't say whether it worked", "3": "try another address", "400": "I don't understand this", "401": "not without a password", "403": "forbidden",
           "404": "there is no such page", "4": "no", "5": "an error"}
PROGRAM = re.compile(r"(?:[A-Za-z][\w.+-]{1,30})/v?\d[\w.]{0,20}|\b(?:nginx|Apache|cloudflare|Debian|Ubuntu|Unix|Win32|Win64|Red Hat|CentOS)\b")        # what can be the name of a program
OURS = [ipaddress.ip_network(network) for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]
NETWORK = re.compile(r"\b\d+\.\d+\.\d+\.\d+/\d+\b")
NEAR = timedelta(hours=12)

# What each kind of alert is called in the answer of the AI. The other kinds, like malware, can't be explained by what somebody has written down
ACTIVITIES = {"scan": ("ports", "ports and attacks"), "exploit": ("attacks", "ports and attacks"), "guessing": ("guessing passwords",), "dos": ("load test",), "control": ("regular calls",), "web": ("all pages",)}
ACTIVITIES |= {"slow scan": ACTIVITIES["scan"], "slow guessing": ACTIVITIES["guessing"], "beacon": ACTIVITIES["control"]}
CHOICES = [*dict.fromkeys(name for names in ACTIVITIES.values() for name in names), "ordinary use", "something else"]
READER = """You read what a company has written down about its computers and its plans, and sort it. You are asked about one side and one computer. For each thing that the text says this side does with this computer, copy the whole sentence, say in your own words what this side does there, and choose one of these:
- ports: looks which ports or services are open
- attacks: tries known attacks, or looks for missing updates
- ports and attacks: both of these
- guessing passwords: tries whether a weak password works that is not its own
- load test: finds out how many visitors the computer can take
- regular calls: calls or asks again and again, every few seconds or minutes
- all pages: reads every page
- ordinary use: visits it, signs in with its own password or key, uses it, copies files, looks after it
- something else
Use only what the text says. If it does not say what this side does with this computer, the list stays empty. Do not guess what else this side could do."""
FORM = {"type": "object", "required": ["activities"], "properties": {"activities": {"type": "array", "maxItems": 4, "items": {"type": "object", "required": ["sentence", "in_short", "activity"], "properties": {
    "sentence": {"type": "string", "maxLength": 250, "description": "Copied word for word from the text"},
    "in_short": {"type": "string", "maxLength": 80, "description": "What this side does there, in at most ten words"},
    "activity": {"type": "string", "enum": CHOICES}}}}}}
TIME_READER = """You compare what a company has written down with the time when something happened. Quote the part of the text that names a day or a time, and say whether this happened then. A few minutes earlier or later is still the same time. If the text names no day and no time for this, it does not cover it."""


def ours(address):
    return any(ipaddress.ip_address(address) in network for network in OURS)


def who(address, company):
    """WEB01 (10.10.20.10), or an address that nobody knows"""
    if address in company.computers:
        return f"{company.computers[address][0]} ({address})"
    return f"{address}, an unknown computer inside" if ours(address) else f"{address}, an address outside the company"


def called(text, company):
    """The detector knows only addresses. People and the AI prefer names."""
    text = re.sub(r"looked for \S+", "looked for a name from the attack", text)       # the attacker has chosen this name
    return re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", lambda found: company.computers.get(found[0], (found[0],))[0], text)


def take(raw, others=(), company=None, shift=timedelta()):
    """An alert as the detector gives it to other programs, in the form that the rest of this program uses, and what else happened."""
    def when(seconds):
        return (datetime.fromtimestamp(seconds) + shift).replace(microsecond=0)
    findings = raw.get("findings", [])
    scanned = raw.get("targets") or [row["target"] for row in raw.get("evidence", [])]          # the second is only some of them, but older detectors know no more
    targets = sorted({raw["target"], *(scanned if raw["kind"] in SEVERAL else [])}, key=ipaddress.ip_address)
    alert = {"sensor": "network", "number": raw["id"], "kind": raw["kind"], "rule": KINDS.get(raw["kind"], raw["kind"]), "src": raw["source"], "targets": targets, "port": raw["port"],
             "account": "", "detail": called(raw["detail"], company), "first_seen": str(when(raw["first_seen"])), "last_seen": str(when(raw["last_seen"])), "times": raw["connections"], "changed": raw["last_seen"],
             "urgent": raw["urgent"], "worked": raw["kind"] == "exploit" and raw["urgent"] == 3,
             "weaknesses": raw["reasons"].get("weaknesses", []), "unnumbered": raw["reasons"].get("unnumbered", []),
             "techniques": sorted({one["technique"] for one in findings if one["technique"]}),
             "programs": sorted({name for one in findings for name in PROGRAM.findall(one.get("server", ""))})}       # what the attacked server says it is

    events, seen = [], {}
    for one in sorted(findings, key=lambda one: (-one["worked"], one["answer"].startswith("4"), one["time"])):
        key = one["title"], one["cve"], one["target"], one["port"], one["worked"]
        if key in seen:
            seen[key].text = re.sub(r"(?: \((\d+) times\))?$", lambda found: f" ({int(found[1] or 1) + 1} times)", seen[key].text, count=1)
            continue
        where = f"port {one['port']} of {who(one['target'], company)}"
        code = one["answer"][:3]
        meaning = next((text for start, text in sorted(ANSWERS.items(), reverse=True) if code.startswith(start)), "")
        text = f"{one['title']} ({where})" if one["worked"] else f"tried the weakness {one['title']}{' (' + one['cve'] + ')' if one['cve'] else ''} at {where}; " + (
            f"the server answered {code}: {meaning}" if meaning else "nobody saw an answer")
        words = " ".join(filter(None, (one["asked"], one["trick"])))
        seen[key] = Event(when(one["time"]), one["source"], "", text, message=words)
        events.append(seen[key])
    if not findings:
        why = " ".join(called(one, company) for one in raw["reasons"].get("why", []))       # what the detector has counted over hours and days
        events.append(Event(when(raw["first_seen"]), raw["source"], "", f"{alert['detail'].removeprefix(company.computers.get(raw['source'], (raw['source'],))[0])} {why}".strip()))
    for other in others:
        if other["id"] != raw["id"] and {other["source"], other["target"]} & {raw["source"], *targets} and abs(other["first_seen"] - raw["first_seen"]) < NEAR.total_seconds():
            events.append(Event(when(other["first_seen"]), other["source"], "", f"(another alert) {KINDS.get(other['kind'], other['kind'])}: {called(other['detail'], company)}"))
    for number, event in enumerate(events, 1):
        event.number = number
    return alert, events


def sides(alert, company, text=""):
    """Who did it, and to whom. If it is about a text, it calls the computers as the text does, because code has compared them already."""
    def name(address):
        known = company.computers.get(address, (address,))[0]
        if mentions(text, address) or mentions(text, known):
            return known
        network = next((network for network in NETWORK.findall(text) if ipaddress.ip_address(address) in ipaddress.ip_network(network, strict=False)), None)
        return f"{known}, which is in {network}," if network else who(address, company) + "," * (known == address) if not text or known == address else f"{known}, a computer of the company,"

    targets = alert["targets"]
    networks = {called.partition(", which is ")[2].rstrip(",") for called in map(name, targets)}
    if len(targets) <= 3:
        target = " and ".join(map(name, targets))
    elif len(networks) == 1 and networks != {""}:
        target = f"the computers {networks.pop()}"
    elif text and all(mentions(text, one) or mentions(text, company.computers.get(one, (one,))[0]) for one in targets):
        target = "the servers that the text names"
    else:
        target = f"{len(targets)} computers: {', '.join(company.computers.get(one, (one,))[0] for one in targets[:12])}"
    return name(alert["src"]), target.rstrip(",")


def statement(alert, company, text=""):
    """What happened, in one sentence."""
    (source, target), (first, last) = sides(alert, company, text), times(alert)
    seconds = max(round((last - first).total_seconds()), 1)
    took = f"{seconds} seconds" if seconds < 120 else f"{seconds // 60} minutes" if seconds < 7200 else f"{seconds // 3600} hours" if seconds < 172800 else f"{seconds // 86400} days"
    often = max(round(seconds / max(alert["times"] - 1, 1)), 1)
    every = f"{often} seconds" if often < 100 else f"{round(often / 60)} minutes" if often < 5400 else f"{round(often / 3600)} hours"
    return {"exploit": f"{source} tried {'known attacks' if len(alert['weaknesses']) + len(alert['unnumbered']) > 1 else 'a known attack'} at {target}",
            "scan": f"{source} went through the ports of {target}, to see which ones are open",
            "guessing": f"{source} tried {many_words(alert['times'])} passwords at {target}, one after the other, and none was right",
            "dos": f"{source} flooded {target} with {alert['times']:,} calls in {took}",
            "web": f"{source} asked for a lot of pages, one after the other, at {target}",
            "control": f"{source} called port {alert['port']} of {target}. It did so every {every} for {took}, as regularly as a clock",
            "slow scan": f"{source} went through the ports of {target}, to see which ones are open, and took {took} for it",
            "slow guessing": f"{source} tried {many_words(alert['times'])} passwords at {target}, one after the other, in {took}, and none was right",
            "beacon": f"{source} called port {alert['port']} of {target}. It did so for {took}, as regularly as a clock"}.get(alert["kind"], alert["detail"])


def many_words(number):
    return "some" if number < 100 else "hundreds of" if number < 1000 else "thousands of"


def speaks_of(text, address, company):
    """Whether a text can be about this computer: by its name, its address, its network, or because it says "every server"."""
    if mentions(text, address) or (address in company.computers and mentions(text, company.computers[address][0])):
        return True
    if any(ipaddress.ip_address(address) in ipaddress.ip_network(network, strict=False) for network in NETWORK.findall(text)):
        return True
    return re.search(r"\b(?:all|every|each)\b" if address in company.computers else r"\b(?:internet|outside|anybody|everybody|strangers?)\b" if not ours(address) else r"(?!)", text, re.I) is not None


def reasons(alert, company):
    """The jobs of the computers on both sides and the changes of that day, each with the problems that code can see."""
    first, last = times(alert)
    always, found = ["the attack worked, whatever the reason was"] if alert["worked"] else [], []
    if alert["kind"] not in ACTIVITIES:
        always.append(f"no job and no plan explains {KINDS.get(alert['kind'], alert['kind']).lower()}")
    names = {address: company.computers.get(address, (address,))[0] for address in (alert["src"], *alert["targets"])}
    for address in (alert["src"], *alert["targets"][:1]):
        if address not in company.computers or (address != alert["src"] and (len(alert["targets"]) > 1 or alert["kind"] in ("exploit", "malware", "phishing", "trap", "listed"))):
            continue                                          # what a server is for doesn't explain why somebody attacks it
        name, job = company.computers[address]
        problems = [] if name in company.machines else ["people work on it, so it has no job of its own"]
        for other in alert["targets"] if address == alert["src"] else [alert["src"]]:
            if not problems and not speaks_of(job, other, company):
                problems.append(f"it doesn't mention {names[other]}")
        found.append({"source": name, "text": f"{name}, {address}: {job}", "problems": problems + always})
    for change in company.changes_on(first.date()):
        problems, systems = [], change.systems.split(", ")
        if change.status != "approved":
            problems.append(f"it was {change.status}" if change.status == "rejected" else f"it is {change.status}")
        if not (change.start <= first and last <= change.end):
            problems.append(f"it was planned for {change.start:%H:%M} to {change.end:%H:%M}")
        for address in (alert["src"], *alert["targets"]):
            if not (names[address] in systems or mentions(change.text, address) or mentions(change.text, names[address])):
                problems.append(f"it doesn't mention {names[address]}")
        found.append({"source": change.number, "text": str(change), "problems": problems + always})
    return found


def covers(reason, alert, company, **options):
    """Whether the text says that this would happen. The AI sorts what the text says, but doesn't get to know what happened, so it can't make it fit. Code compares."""
    text, (source, target) = reason["text"], sides(alert, company, reason["text"])
    if not ours(alert["src"]) and not mentions(text, alert["src"]):
        source = f"strangers on the internet, like {alert['src']},"
    found = activities(text, source, target, **options)
    fits = next((one for one in found if one["activity"] in ACTIVITIES[alert["kind"]]), None)
    because = "The text only says: " + "; ".join(one["in_short"].rstrip(".") for one in found) + "." if found else "The text doesn't say what they do with each other."
    said = {statement(alert, company, text): {"quote": fits["sentence"] if fits else "", "because": because, "covered": fits is not None}}
    if fits and reason["source"] in company.machines and re.search(TIMES, text, re.I):         # code has checked the time of a change
        said |= on_time(text, times(alert)[0], **options)
    return said


def activities(text, source, target, warn=True, chat=model.chat, **options):
    """What the text says that one side does with the other, sorted by the AI. Only sentences that are really there count."""
    messages = [{"role": "system", "content": READER + (WARNING if warn else "")}, {"role": "user", "content": f"The text:\n{text}\n\nWhat does the text say that {source} {'do' if source.startswith('strangers') else 'does'} with {target}?"}]
    return [one for one in (model.fields(chat(messages, form=FORM, **options)) or {}).get("activities", []) if quoted(one["sentence"], text)]


def on_time(text, when, **options):
    """Whether something happened when the text says. For people and for the AI, 07:01 is about 07:00."""
    about = when + timedelta(minutes=2, seconds=30)
    about -= timedelta(minutes=about.minute % 5)
    return read(text, {}, f"{when:%A, %d %B %Y}", [f"It happened on a {about:%A, at about %H:%M (%d %B %Y)}"], reader=TIME_READER, longest=160, **options)
