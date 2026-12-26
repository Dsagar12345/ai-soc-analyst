"""What the AI can look up: the weaknesses that attackers use, and their techniques. learn.py gets both.

A small AI model has heard about famous weaknesses, but it mixes up their versions, and it can't know those that were
found after its training. So nothing about a weakness comes from its memory.
"""
import json
import pathlib
import re
from collections import Counter
from datetime import date
from functools import cached_property

from . import learn, versions
from .learn import COMMON

NUMBER = re.compile(r"CVE-\d{4}-\d{4,8}")
# MITRE calls some things by other names than most people
ALSO = {"T1046": "port scan", "T1595.002": "scan for weaknesses", "T1110": "guess passwords", "T1071.001": "remote control, beacon, bot, over the web",
        "T1190": "attack on a public server or website, with a known weakness", "T1498": "flood, denial of service, DDoS", "T1499": "slow or expensive requests, denial of service",
        "T1105": "download of a program, malware", "T1003.006": "copy all passwords from the domain", "T1098.007": "add an account to a group, domain admins"}


class Knowledge:
    def __init__(self, folder=learn.FOLDER, ask=learn.record):
        self.folder, self.ask = pathlib.Path(folder), ask                # "ask" gets a record from the internet, or is None

    def read(self, name):
        return {row["number"]: row for row in json.loads((self.folder / name).read_text(encoding="utf-8"))["rows"]}

    @cached_property
    def weaknesses(self):
        return self.read("weaknesses.json")

    @cached_property
    def techniques(self):
        return self.read("techniques.json")

    @cached_property
    def written(self):
        """What people have written down by hand about programs."""
        return json.loads((self.folder / "programs.json").read_text(encoding="utf-8"))

    @cached_property
    def programs(self):
        """What kind of program each one on CISA's list is."""
        return {row["name"]: row for row in self.written["rows"]}

    @cached_property
    def servers(self):
        """What usually runs on servers, and in which languages it is written."""
        return {name: line["in"] for line in self.written["servers"] for name in line["names"]}

    @property
    def relatives(self):
        return self.written["relatives"]

    @property
    def brings(self):
        return self.written["brings"]

    @property
    def without(self):
        return self.written["without"]

    @cached_property
    def words(self):
        """How many techniques have each word. A rare word says more."""
        return Counter(word for one in self.techniques.values() for word in set(split(named(one) + " " + one["about"])))

    def weakness(self, number):
        """One weakness, or None if nobody knows this number.

        If attackers aren't known to use it, it isn't in the list, so the official record is downloaded. Only the
        number leaves this computer, and never a log.
        """
        number = number.strip().upper()
        if number in self.weaknesses or not NUMBER.fullmatch(number):
            return self.weaknesses.get(number)
        file = self.folder / "more" / f"{number}.json"
        if not file.exists():
            if not self.ask:
                return None
            try:
                found = learn.weakness(self.ask(number))
            except (OSError, KeyError, ValueError):
                return None
            file.parent.mkdir(exist_ok=True)
            file.write_text(json.dumps(found, ensure_ascii=False), encoding="utf-8")
        return json.loads(file.read_text(encoding="utf-8"))

    def find(self, words, most=3):
        """The techniques that fit best: by their number, or by words like "password spraying"."""
        numbers = re.findall(r"T\d{4}(?:\.\d{3})?", words.upper())
        if numbers:
            return [self.techniques[number] for number in dict.fromkeys(numbers) if number in self.techniques][:most]
        wanted, scores = set(split(words)), {}
        for number, one in self.techniques.items():
            name, about = set(split(named(one))), set(split(one["about"]))
            score = sum((3 * (word in name) + (word in about)) / self.words[word] ** 0.5 for word in wanted if word in self.words)
            if score:
                scores[number] = score / len(name) ** 0.3
        return [self.techniques[number] for number in sorted(scores, key=scores.get, reverse=True)[:most]]


def named(technique):
    return f"{technique['name']} {ALSO.get(technique['number'], '')}"


def split(text):
    """The words of a text, without their endings: "guessing passwords" -> guess, password"""
    return [re.sub(r"(?:ing|ed|es|s|er|ers)$", "", word) if len(word) > 4 else word for word in re.findall(r"[a-z0-9]+", text.lower())]


def describe(weakness):
    """For the AI and for people."""
    lines = [f"{weakness['number']}: {weakness['name']}", weakness["about"]]
    programs = [f"{one['name']} {listed(one)}{' on ' + ', '.join(one['systems'][:4]) if one.get('systems') else ''}" for one in weakness["programs"][:8]]
    if programs:
        lines.append("Programs that have it: " + "; ".join(programs) + ("; and others" if len(weakness["programs"]) > 8 else "") + ".")
    if weakness.get("used_since"):
        lines.append(f"Attackers use it, says CISA since {date.fromisoformat(weakness['used_since']):%B %Y}." + (" Ransomware groups use it too." if weakness.get("ransomware") else ""))
    return "\n".join(lines)


def listed(program):
    """In which versions"""
    text = ", ".join(program.get("have_it", [])[:12])
    if program.get("others"):
        return f"in all versions but {', '.join(program['do_not'][:12])}" if program.get("do_not") else "in some versions that the record doesn't list clearly"
    return text + (" and others" if program.get("unclear") and text else "" if text else "in versions that the record doesn't list clearly")


def explain(technique, knowledge):
    text = f"{technique['number']} {technique['name']} ({', '.join(technique['tactics'])}): {technique['about']}"
    if technique["next"]:
        text += f"\nOf the {technique['groups']} groups that MITRE knows to do this, many also did: " + ", ".join(
            f"{number} {knowledge.techniques[number]['name']} ({share:.0%})" for number, share in technique["next"] if number in knowledge.techniques)
    return text


SYSTEM = re.compile(r"\b(?:ubuntu|debian|fedora|suse|opensuse|leap|enterprise linux)\b", re.I)      # records also name the systems that bring a program along


def has(weakness, words):
    """Do the programs in a text like "WordPress 7.0.3 on Apache" have this weakness? True, False, or None if that isn't certain.

    Only the right program counts: "Apache Tomcat 9.0.1" says nothing about a weakness in Apache's web server. And if the
    text names it twice, like a new one and a forgotten old one, both count. If several programs have the weakness, all of
    them have to be in the text for a "no".
    """
    answers = []
    for program in weakness["programs"]:
        there = mentioned(program, words)
        if not there and not SYSTEM.search(program["name"].replace("_", " ")):
            answers.append(None)
        for version in there:
            inside = [versions.inside(version, text) for text in program.get("have_it", [])] if version else [None]
            if version and program.get("others") and not any(versions.inside(version, text) for text in program.get("do_not", [])):
                inside.append(True)
            answers.append(True if True in inside else None if None in inside or program.get("unclear") else False)
    return True if True in answers else None if None in answers or not answers else False


def mentioned(program, words):
    """The versions of this program in a text, one for each time that it is named. None if there is no version."""
    name, maker = (re.findall(r"[a-z0-9]+", program.get(key, "").lower().replace("_", " ")) for key in ("name", "maker"))
    core = [word for word in name if word not in {*maker, *COMMON}] or [word for word in name if word not in COMMON] or name
    common = rf"(?:\W+(?:{'|'.join(COMMON | {'version', 'v', 'edition', 'enterprise', 'community'})}))*"
    whole = rf"{common}\W+".join(re.sub(r"(?<=[a-z])\d$", r"\\g<0>?", re.escape(word)).replace(r"\g<0>", word[-1]) for word in core)
    found = re.finditer(rf"(?<![a-z0-9]){whole}(?![a-z0-9])(?:{common}\W+v?({versions.NUMBER})(?![\w]))?", words.lower())
    return [one[1] for one in found] if core else []
