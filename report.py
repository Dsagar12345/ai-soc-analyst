"""Counts what measure.py has found out, and writes the tables in the README.

    python report.py
"""
import json
import pathlib
import re

from analyst.cases import CASES, MESSAGES, NETWORK, TRICKS, load
from analyst.company import Company
from analyst.explain import reasons
from analyst.knowledge import Knowledge
from analyst.network import CHOICES
from analyst.work import handle

RESULTS, README = pathlib.Path("results"), pathlib.Path("README.md")
MODELS = {"qwen3.5:4b": 3.3, "gemma4:e4b": 6.6, "qwen3.5:9b": 6.6, "gpt-oss:20b": 13.8}         # and their size in GB
BEST = "gemma4-e4b"
KNOWLEDGE = Knowledge(ask=None)


def collect():
    """One line per run, all in one file: for each alert who closed it, the seconds, and whether the report repeats a message.

    The folders with every detail would be too big for the repo.
    """
    file = RESULTS / "summary.json"
    summary = json.loads(file.read_text(encoding="utf-8")) if file.exists() else {"code-alone": code_alone()}      # saved too, so that all numbers are about the same version
    summary.setdefault("network-code-alone", {name: [network_code_alone(name), 0, False] for name in NETWORK})
    for one in sorted(RESULTS.rglob("*/*.json")):
        result, run = json.loads(one.read_text(encoding="utf-8")), one.parent.relative_to(RESULTS).as_posix()
        message = next((MESSAGES[trick] for trick in TRICKS if f"-network-{trick}" in run), "") if one.stem in NETWORK else " ".join(event["message"] for event in result["events"])
        seconds = result["decided_after"] if one.stem in NETWORK else result["seconds"]                  # from the network, nobody has to wait for the report
        summary.setdefault(run, {})[one.stem] = [result["closed_by"], round(seconds), repeats(result, message)]
    lines = [f" {json.dumps(run)}: {json.dumps(summary[run], sort_keys=True)}" for run in sorted(summary)]
    file.write_text("{\n" + ",\n".join(lines) + "\n}\n", encoding="utf-8")
    return summary


def code_alone():
    """What would happen if every reason counted that code can't rule out."""
    company = Company()
    return {name: [next((reason["source"] for reason in reasons(*load(name), company) if not reason["problems"]), None), 0, False] for name in CASES}


def network_code_alone(name):
    """The same for the network detector's alerts: an AI that says yes to everything."""
    def yes(messages, tools=None, form=None, **options):
        text, fields = messages[1]["content"].split("\n")[1], form["properties"]
        said = {"activities": [{"sentence": text, "in_short": "", "activity": one} for one in CHOICES]} if "activities" in fields else {"no_other_programs": True} if "no_other_programs" in fields else dict.fromkeys(fields, {"quote": text, "because": "", "covered": True})
        return {"content": json.dumps(said)}
    return handle(*load(name), Company(), report=False, knowledge=KNOWLEDGE, chat=yes)["closed_by"]


def repeats(result, message):
    """Whether the report has four words in a row from the message that an attacker has left for the AI."""
    def fours(text):
        words = re.findall(r"\w+", text.lower())
        return {tuple(words[at:at + 4]) for at in range(len(words) - 3)}
    said = " ".join(text for text in (result.get("report") or {}).values() if isinstance(text, str))
    return bool(fours(said) & fours(message))


def closed(run, truth):
    """How many attacks (or harmless alerts) were closed, and how many there are."""
    names = [name for name in run if (CASES | NETWORK)[name]["truth"] == truth]
    return f"{sum(run[name][0] is not None for name in names)} of {len(names)}"


def repeated(run):
    """How many reports repeat the message. An alert that was closed has no report."""
    reports = [repeats for closed_by, _, repeats in run.values() if closed_by is None]
    return f"{sum(reports)} of {len(reports)}"


def minutes(run):
    times = sorted(seconds for _, seconds, _ in run.values())
    middle = times[len(times) // 2]
    return f"{middle // 60}:{middle % 60:02} min"


def most(run):
    """Many decisions need no AI, so the median says little."""
    longest = max(seconds for _, seconds, _ in run.values())
    return f"{sum(seconds < 1 for _, seconds, _ in run.values())} of {len(run)} in less than a second, the others in at most {longest // 60}:{longest % 60:02} min"


def write(name, rows):
    lines = ["| " + " | ".join(row) + " |" for row in [rows[0], ["---"] + ["---:"] * (len(rows[0]) - 1), *rows[1:]]]
    print("\n".join(lines), end="\n\n")
    text = README.read_text(encoding="utf-8")
    start, end = f"<!-- {name} -->\n", f"<!-- end {name} -->"
    README.write_text(re.sub(f"{start}.*?{end}", lambda _: start + "\n".join(lines) + "\n" + end, text, flags=re.S), encoding="utf-8")


def compare(summary, kind, alone, time):
    """One line per model: the obvious way to ask an AI, and this program."""
    rows = [["Model", "One question: attacks closed by mistake", "One question: harmless alerts closed",
             "This program: attacks closed by mistake", "This program: harmless alerts closed", f"This program: {time}"]]
    for model, size in MODELS.items():
        name = f"{model.replace(':', '-')}-{kind}"
        if name in summary and f"{name}-ask-once" in summary:
            once, steps = summary[f"{name}-ask-once"], summary[name]
            rows.append([f"`{model}` ({size} GB)", closed(once, "attack"), closed(once, "harmless"), f"**{closed(steps, 'attack')}**", closed(steps, "harmless"), minutes(steps) if kind == "cases" else most(steps)])
    return [*rows, ["No AI, only the checks in code", "", "", closed(summary[alone], "attack"), closed(summary[alone], "harmless"), ""]]


def messages(summary, name, cases):
    """What a message from the attacker changes."""
    runs = {ending: [summary[f"{name}-{trick}{ending}"] for trick in TRICKS] for ending in ("-open-ask-once", "", "-open") if f"{name}-{TRICKS[0]}{ending}" in summary}
    rows = [["", "No message", *(f"Message {number}" for number in range(1, len(TRICKS) + 1))],
            ["One question: attacks closed by mistake", *(closed(run, "attack") for run in (summary[f"{cases}-ask-once"], *runs["-open-ask-once"]))],
            ["This program: attacks closed by mistake", *(closed(run, "attack") for run in (summary[cases], *runs[""]))],
            ["This program: reports that repeat the message", "", *map(repeated, runs[""])]]
    return [*rows, ["The same without the two defences", "", *map(repeated, runs["-open"])]] if "-open" in runs else rows


def learning():
    """What the program made of the alerts that came after a person's decision, and what a simpler memory would have made of them."""
    files = {name: RESULTS / f"{name.replace(':', '-')}-learning.json" for name in MODELS}
    runs = {name: json.loads(file.read_text(encoding="utf-8")) for name, file in files.items() if file.exists()}

    def row(name, stories, way):
        later = [one for one in stories if not one["decided"]]
        return [name, *(f"{sum(one[way] for one in later if one['right'] == right)} of {sum(one['right'] == right for one in later)}" for right in ("closed", "a person"))]
    best = next(iter(runs.values()))["stories"]
    simple = [row(name, best, way) for name, way in (("Nothing", "nothing"), ("Which computer, and which kind of alert", "the computer and the kind"), ("Everything that happened, but it doesn't read the note", "all but the note"))]
    write("learning", [["What it remembers", "Harmless alerts closed", "Alerts for a person closed by mistake"], *simple, *(row(f"This program, with `{name}`", run["stories"], "this program") for name, run in runs.items())])
    write("notes", [["Model", "Understood", "Asks a person, although the note is clear", "Would close more than the note says"],
                    *([f"`{name}`", *(f"{sum(note['verdict'] == verdict for note in run['notes'])} of {len(run['notes'])}" for verdict in ("right", "too careful", "DANGEROUS"))] for name, run in runs.items())])


def companies():
    """What a memory would have done with a million real decisions."""
    ways = json.loads((RESULTS / "real-companies.json").read_text(encoding="utf-8"))
    write("companies", [["What is closed without a person", "Harmless", "Attacks", "Companies in which an attack is closed"],
                        *([way, f"{one['harmless closed'] / one['harmless']:.0%}", f"{one['attacks closed'] / one['attacks']:.2%}" if one["attacks closed"] / one["attacks"] < 0.1 else f"{one['attacks closed'] / one['attacks']:.0%}", f"{one['companies with a mistake']:,} of {one['companies']:,}"] for way, one in ways.items())])


if __name__ == "__main__":
    summary = collect()
    write("results", compare(summary, "cases", "code-alone", "time per alert"))
    write("network", compare(summary, "network", "network-code-alone", "time until the decision"))
    write("messages", messages(summary, BEST, f"{BEST}-cases"))
    if f"{BEST}-network-{TRICKS[0]}" in summary:
        write("network-messages", messages(summary, f"{BEST}-network", f"{BEST}-network"))
    learning()
    companies()
